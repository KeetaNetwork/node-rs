//! The config and tree state accounts (SPEC i).

use super::{ADDRESS_LEN, Address, DEPTH, RING, ZERO};
use crate::Digest;
use crate::encode::{digest_from_slice, digest_to_bytes};

pub const CONFIG_LEN: usize = 177;
pub const TREE_LEN: usize = 16 + 32 * DEPTH + 32 * RING;
pub const FLAG_DEPOSITS_OPEN: u8 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
	pub version: u8,
	pub flags: u8,
	pub unit_exp: u8,
	pub network_id: u64,
	pub token: Address,
	pub verifier: Address,
	pub admin: Address,
	pub salt: [u8; 32],
	pub pool_id: [u8; 32],
}

impl Config {
	pub fn deposits_open(&self) -> bool {
		self.flags & FLAG_DEPOSITS_OPEN != 0
	}

	pub fn to_bytes(&self) -> [u8; CONFIG_LEN] {
		let mut b = [0u8; CONFIG_LEN];
		b[0] = self.version;
		b[1] = self.flags;
		b[2] = self.unit_exp;
		b[3..11].copy_from_slice(&self.network_id.to_le_bytes());
		b[11..45].copy_from_slice(&self.token);
		b[45..79].copy_from_slice(&self.verifier);
		b[79..113].copy_from_slice(&self.admin);
		b[113..145].copy_from_slice(&self.salt);
		b[145..].copy_from_slice(&self.pool_id);
		b
	}

	pub fn parse(b: &[u8]) -> Option<Self> {
		if b.len() != CONFIG_LEN {
			return None;
		}
		let a = |at: usize| -> Option<Address> { b[at..at + ADDRESS_LEN].try_into().ok() };
		Some(Self {
			version: b[0],
			flags: b[1],
			unit_exp: b[2],
			network_id: u64::from_le_bytes(b[3..11].try_into().ok()?),
			token: a(11)?,
			verifier: a(45)?,
			admin: a(79)?,
			salt: b[113..145].try_into().ok()?,
			pool_id: b[145..].try_into().ok()?,
		})
	}
}

/// Read and write access to the 5,136-byte tree account:
/// `0 next_index u64 | 8 root_count u64 | 16 frontier[32] | 1040 roots[128]`.
pub struct TreeAccount<'a>(pub &'a [u8]);
pub struct TreeAccountMut<'a>(pub &'a mut [u8]);

const FRONTIER: usize = 16;
const ROOTS: usize = 16 + 32 * DEPTH;

impl TreeAccount<'_> {
	pub fn is_valid(&self) -> bool {
		self.0.len() == TREE_LEN
	}

	pub fn next_index(&self) -> u64 {
		u64::from_le_bytes(self.0[0..8].try_into().unwrap_or_default())
	}

	pub fn root_count(&self) -> u64 {
		u64::from_le_bytes(self.0[8..16].try_into().unwrap_or_default())
	}

	pub fn frontier(&self) -> Option<[Digest; DEPTH]> {
		let mut f = [[0u32; 8]; DEPTH];
		for (k, d) in f.iter_mut().enumerate() {
			*d = digest_from_slice(&self.0[FRONTIER + 32 * k..FRONTIER + 32 * k + 32])?;
		}
		Some(f)
	}

	pub fn root_slot(&self, slot: usize) -> &[u8] {
		&self.0[ROOTS + 32 * slot..ROOTS + 32 * slot + 32]
	}

	pub fn latest_root(&self) -> Option<&[u8]> {
		let n = self.root_count();
		(n > 0).then(|| self.root_slot(((n - 1) % RING as u64) as usize))
	}

	/// Whether `root` (32 bytes, non-zero) is one of the ring's stored roots.
	pub fn has_root(&self, root: &[u8; 32]) -> bool {
		if *root == [0u8; 32] {
			return false;
		}
		let used = self.root_count().min(RING as u64) as usize;
		(0..used).any(|s| self.root_slot(s) == root)
	}
}

impl TreeAccountMut<'_> {
	pub fn view(&self) -> TreeAccount<'_> {
		TreeAccount(self.0)
	}

	/// next 0, root_count 1, roots[0] = zero[32], everything else zero.
	pub fn init(&mut self) {
		self.0.fill(0);
		self.0[8..16].copy_from_slice(&1u64.to_le_bytes());
		self.0[ROOTS..ROOTS + 32].copy_from_slice(&digest_to_bytes(&ZERO[DEPTH]));
	}

	pub fn set_next_index(&mut self, n: u64) {
		self.0[0..8].copy_from_slice(&n.to_le_bytes());
	}

	pub fn set_frontier(&mut self, f: &[Digest; DEPTH]) {
		for (k, d) in f.iter().enumerate() {
			self.0[FRONTIER + 32 * k..FRONTIER + 32 * k + 32].copy_from_slice(&digest_to_bytes(d));
		}
	}

	pub fn push_root(&mut self, root: &Digest) {
		let n = self.view().root_count();
		let slot = (n % RING as u64) as usize;
		self.0[ROOTS + 32 * slot..ROOTS + 32 * slot + 32].copy_from_slice(&digest_to_bytes(root));
		self.0[8..16].copy_from_slice(&(n + 1).to_le_bytes());
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn tree_account_ring_wraps() {
		let mut b = [0u8; TREE_LEN];
		let mut t = TreeAccountMut(&mut b);
		t.init();
		assert!(t.view().has_root(&digest_to_bytes(&ZERO[DEPTH])) || ZERO[DEPTH] == [0; 8]);
		for i in 1..=200u32 {
			t.push_root(&[i; 8]);
		}
		let v = t.view();
		assert_eq!(v.root_count(), 201);
		assert_eq!(v.latest_root().unwrap(), digest_to_bytes(&[200; 8]));
		assert!(v.has_root(&digest_to_bytes(&[200; 8])));
		assert!(v.has_root(&digest_to_bytes(&[73; 8])));
		assert!(!v.has_root(&digest_to_bytes(&[72; 8])));
	}

	#[test]
	fn config_round_trips() {
		let c = Config {
			version: 1,
			flags: 1,
			unit_exp: 9,
			network_id: 7,
			token: [1; 34],
			verifier: [2; 34],
			admin: [3; 34],
			salt: [4; 32],
			pool_id: [5; 32],
		};
		assert_eq!(Config::parse(&c.to_bytes()), Some(c));
		assert_eq!(TREE_LEN, 5136);
	}
}
