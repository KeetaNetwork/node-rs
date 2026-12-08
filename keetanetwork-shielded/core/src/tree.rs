//! The depth-32 append-only commitment tree: frontier and per-note witnesses (SPEC e).

use alloc::vec::Vec;

use crate::Digest;
use crate::abi::{DEPTH, frontier_append};
use crate::encode::{digest_from_slice, digest_to_bytes};
use crate::poseidon2::Poseidon2;

pub use crate::abi::ZERO;

pub const MAX_LEAVES: u64 = 1 << DEPTH;
pub const FRONTIER_BYTES: usize = 8 + 32 + 32 + 32 * DEPTH;
pub const WITNESS_BYTES: usize = 4 + 8 + 32 + 32 * DEPTH + 32 * DEPTH;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TreeError {
	Full,
	NotLastLeaf,
	Encoding,
}

/// The tree's right edge: what is needed to append and to know the root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frontier {
	next: u64,
	last: Digest,
	root: Digest,
	frontier: [Digest; DEPTH],
}

impl Default for Frontier {
	fn default() -> Self {
		Self::new()
	}
}

impl Frontier {
	pub fn new() -> Self {
		Self { next: 0, last: [0; 8], root: ZERO[DEPTH], frontier: [[0; 8]; DEPTH] }
	}

	pub fn size(&self) -> u64 {
		self.next
	}

	pub fn last(&self) -> Option<Digest> {
		(self.next > 0).then_some(self.last)
	}

	pub fn frontier(&self) -> &[Digest; DEPTH] {
		&self.frontier
	}

	pub fn try_append(&mut self, leaf: &Digest) -> Result<u32, TreeError> {
		if self.next >= MAX_LEAVES {
			return Err(TreeError::Full);
		}
		let index = self.next as u32;
		let p = Poseidon2::new();
		let nodes = frontier_append(&mut self.frontier, index, leaf, |l, r| p.compress(l, r));
		self.root = nodes[DEPTH];
		self.last = *leaf;
		self.next += 1;
		Ok(index)
	}

	/// Panics when the tree is full (2^32 leaves).
	pub fn append(&mut self, leaf: &Digest) -> u32 {
		self.try_append(leaf).expect("commitment tree full")
	}

	pub fn root(&self) -> Digest {
		self.root
	}

	/// `next u64 LE || last || root || frontier[32]`.
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut b = Vec::with_capacity(FRONTIER_BYTES);
		b.extend_from_slice(&self.next.to_le_bytes());
		b.extend_from_slice(&digest_to_bytes(&self.last));
		b.extend_from_slice(&digest_to_bytes(&self.root));
		for d in &self.frontier {
			b.extend_from_slice(&digest_to_bytes(d));
		}
		b
	}

	pub fn from_bytes(b: &[u8]) -> Result<Self, TreeError> {
		if b.len() != FRONTIER_BYTES {
			return Err(TreeError::Encoding);
		}
		let next = u64::from_le_bytes(b[..8].try_into().map_err(|_| TreeError::Encoding)?);
		if next > MAX_LEAVES {
			return Err(TreeError::Encoding);
		}
		let d = |at: usize| digest_from_slice(&b[at..at + 32]).ok_or(TreeError::Encoding);
		let mut frontier = [[0; 8]; DEPTH];
		for (k, f) in frontier.iter_mut().enumerate() {
			*f = d(72 + 32 * k)?;
		}
		Ok(Self { next, last: d(8)?, root: d(40)?, frontier })
	}
}

/// The authentication path of one leaf, kept current as later leaves are appended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Witness {
	position: u32,
	next: u64,
	leaf: Digest,
	path: [Digest; DEPTH],
	cursor: [Digest; DEPTH],
}

impl Witness {
	/// `f` must have just appended the leaf at `position` (its size is position + 1).
	pub fn try_new(f: &Frontier, position: u32) -> Result<Self, TreeError> {
		if f.size() != u64::from(position) + 1 {
			return Err(TreeError::NotLastLeaf);
		}
		let path = core::array::from_fn(|k| {
			if (position >> k) & 1 == 1 {
				f.frontier[k]
			} else {
				ZERO[k]
			}
		});
		Ok(Self { position, next: f.size(), leaf: f.last, path, cursor: [[0; 8]; DEPTH] })
	}

	/// Panics unless `f` just appended the leaf at `position`.
	pub fn new(f: &Frontier, position: u32) -> Self {
		Self::try_new(f, position).expect("witness must start at the frontier's last leaf")
	}

	pub fn position(&self) -> u32 {
		self.position
	}

	pub fn leaf(&self) -> Digest {
		self.leaf
	}

	pub fn size(&self) -> u64 {
		self.next
	}

	/// Takes every leaf appended to the tree after this witness's leaf, in order.
	pub fn try_append(&mut self, leaf: &Digest) -> Result<(), TreeError> {
		if self.next >= MAX_LEAVES {
			return Err(TreeError::Full);
		}
		let n = self.next as u32;
		// The right sibling being filled is at the highest bit where n and position differ.
		let k = (31 - (n ^ self.position).leading_zeros()) as usize;
		let j = n & ((1u32 << k) - 1);
		let p = Poseidon2::new();
		let mut node = *leaf;
		for (lvl, (cur, zero)) in self.cursor.iter_mut().zip(ZERO.iter()).take(k).enumerate() {
			if (j >> lvl) & 1 == 0 {
				*cur = node;
				node = p.compress(&node, zero);
			} else {
				node = p.compress(cur, &node);
			}
		}
		self.path[k] = node;
		self.next += 1;
		Ok(())
	}

	pub fn append(&mut self, leaf: &Digest) {
		self.try_append(leaf).expect("commitment tree full");
	}

	/// Siblings from the leaf up: path[k] is the sibling at level k.
	pub fn path(&self) -> [Digest; DEPTH] {
		self.path
	}

	pub fn root(&self) -> Digest {
		let p = Poseidon2::new();
		let mut node = self.leaf;
		for (k, s) in self.path.iter().enumerate() {
			node = if (self.position >> k) & 1 == 1 {
				p.compress(s, &node)
			} else {
				p.compress(&node, s)
			};
		}
		node
	}

	/// `position u32 LE || next u64 LE || leaf || path[32] || cursor[32]`.
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut b = Vec::with_capacity(WITNESS_BYTES);
		b.extend_from_slice(&self.position.to_le_bytes());
		b.extend_from_slice(&self.next.to_le_bytes());
		b.extend_from_slice(&digest_to_bytes(&self.leaf));
		for d in self.path.iter().chain(self.cursor.iter()) {
			b.extend_from_slice(&digest_to_bytes(d));
		}
		b
	}

	pub fn from_bytes(b: &[u8]) -> Result<Self, TreeError> {
		if b.len() != WITNESS_BYTES {
			return Err(TreeError::Encoding);
		}
		let position = u32::from_le_bytes(b[..4].try_into().map_err(|_| TreeError::Encoding)?);
		let next = u64::from_le_bytes(b[4..12].try_into().map_err(|_| TreeError::Encoding)?);
		if next <= u64::from(position) || next > MAX_LEAVES {
			return Err(TreeError::Encoding);
		}
		let d = |at: usize| digest_from_slice(&b[at..at + 32]).ok_or(TreeError::Encoding);
		let mut path = [[0; 8]; DEPTH];
		let mut cursor = [[0; 8]; DEPTH];
		for k in 0..DEPTH {
			path[k] = d(44 + 32 * k)?;
			cursor[k] = d(44 + 32 * DEPTH + 32 * k)?;
		}
		Ok(Self { position, next, leaf: d(12)?, path, cursor })
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::abi::frontier_root;
	use crate::poseidon2::compress;

	#[test]
	fn zero_hashes_are_the_published_constants() {
		let mut z = [0u32; 8];
		for (k, zk) in ZERO.iter().enumerate() {
			assert_eq!(*zk, z, "zero[{k}]");
			z = compress(&z, &z);
		}
	}

	fn leaf(i: u32) -> Digest {
		crate::poseidon2::hash(crate::domain::CM, &[i])
	}

	#[test]
	fn witnesses_track_the_root() {
		let mut f = Frontier::new();
		assert_eq!(f.root(), ZERO[DEPTH]);
		let mut ws: Vec<Witness> = Vec::new();
		for i in 0..70u32 {
			let l = leaf(i);
			assert_eq!(f.append(&l), i);
			for w in &mut ws {
				w.append(&l);
			}
			if i % 3 == 0 || i == 63 || i == 64 {
				ws.push(Witness::new(&f, i));
			}
			assert_eq!(frontier_root(f.frontier(), f.size(), compress), f.root());
			for w in &ws {
				assert_eq!(w.root(), f.root(), "witness {} after {}", w.position(), i);
			}
		}
		let w = &ws[5];
		assert_eq!(Witness::from_bytes(&w.to_bytes()).unwrap(), *w);
		assert_eq!(Frontier::from_bytes(&f.to_bytes()).unwrap(), f);
		assert_eq!(Witness::try_new(&f, 3), Err(TreeError::NotLastLeaf));
	}
}
