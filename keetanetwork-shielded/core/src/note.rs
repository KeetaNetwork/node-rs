//! Notes, commitments and nullifiers (SPEC d).

use crate::encode::{limbs_u32, limbs_u64, wide};
use crate::kdf::note_derive;
use crate::poseidon2::Poseidon2;
use crate::{Digest, domain};

pub const MEMO_LEN: usize = 256;
pub const PLAINTEXT_LEN: usize = 297;
pub const PLAINTEXT_VERSION: u8 = 1;
/// First byte of an empty memo.
pub const NO_MEMO: u8 = 0xf6;

#[derive(Clone, PartialEq, Eq)]
pub struct Note {
	pub value: u64,
	pub owner_tag: Digest,
	pub rseed: [u8; 32],
	pub memo: [u8; MEMO_LEN],
}

/// The values a note contributes to its commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Commitment {
	pub rho: Digest,
	pub rcm: Digest,
	pub inner: Digest,
	pub cm: Digest,
}

pub fn rho(rseed: &[u8; 32]) -> Digest {
	wide(&note_derive("rho", rseed))
}

pub fn rcm(rseed: &[u8; 32]) -> Digest {
	wide(&note_derive("rcm", rseed))
}

pub fn owner_tag(ask: &Digest, nk: &Digest) -> Digest {
	let mut x = [0u32; 16];
	x[..8].copy_from_slice(ask);
	x[8..].copy_from_slice(nk);
	Poseidon2::new().hash(domain::OWNER, &x)
}

pub fn inner(owner_tag: &Digest, rho: &Digest, rcm: &Digest) -> Digest {
	let mut x = [0u32; 24];
	x[..8].copy_from_slice(owner_tag);
	x[8..16].copy_from_slice(rho);
	x[16..].copy_from_slice(rcm);
	Poseidon2::new().hash(domain::INNER, &x)
}

/// `H(CM, limbs(value) || inner)`, as the pool computes it for a deposit.
pub fn commit_inner(value: u64, inner: &Digest) -> Digest {
	let mut x = [0u32; 12];
	x[..4].copy_from_slice(&limbs_u64(value));
	x[4..].copy_from_slice(inner);
	Poseidon2::new().hash(domain::CM, &x)
}

pub fn commit(value: u64, owner_tag: &Digest, rseed: &[u8; 32]) -> Commitment {
	let rho = rho(rseed);
	let rcm = rcm(rseed);
	let inner = inner(owner_tag, &rho, &rcm);
	Commitment { rho, rcm, inner, cm: commit_inner(value, &inner) }
}

pub fn nullifier(nk: &Digest, rho: &Digest, position: u32) -> Digest {
	let mut x = [0u32; 18];
	x[..8].copy_from_slice(nk);
	x[8..16].copy_from_slice(rho);
	x[16..].copy_from_slice(&limbs_u32(position));
	Poseidon2::new().hash(domain::NF, &x)
}

/// Memo bytes for UTF-8 text, or the empty memo for an empty text. None if over 256 bytes.
pub fn memo_from_text(text: &str) -> Option<[u8; MEMO_LEN]> {
	let b = text.as_bytes();
	if b.len() > MEMO_LEN {
		return None;
	}
	let mut m = [0u8; MEMO_LEN];
	if b.is_empty() {
		m[0] = NO_MEMO;
	} else {
		m[..b.len()].copy_from_slice(b);
	}
	Some(m)
}

/// The memo's text bytes with trailing zeros stripped; empty for the empty memo.
pub fn memo_payload(memo: &[u8; MEMO_LEN]) -> &[u8] {
	if memo[0] == NO_MEMO {
		return &[];
	}
	let n = memo.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
	&memo[..n]
}

pub fn plaintext(value: u64, rseed: &[u8; 32], memo: &[u8; MEMO_LEN]) -> [u8; PLAINTEXT_LEN] {
	let mut pt = [0u8; PLAINTEXT_LEN];
	pt[0] = PLAINTEXT_VERSION;
	pt[1..9].copy_from_slice(&value.to_le_bytes());
	pt[9..41].copy_from_slice(rseed);
	pt[41..].copy_from_slice(memo);
	pt
}

/// (value, rseed, memo), or None for an unknown version.
pub fn parse_plaintext(pt: &[u8; PLAINTEXT_LEN]) -> Option<(u64, [u8; 32], [u8; MEMO_LEN])> {
	if pt[0] != PLAINTEXT_VERSION {
		return None;
	}
	let value = u64::from_le_bytes(pt[1..9].try_into().ok()?);
	let rseed: [u8; 32] = pt[9..41].try_into().ok()?;
	let memo: [u8; MEMO_LEN] = pt[41..].try_into().ok()?;
	Some((value, rseed, memo))
}

impl Note {
	pub fn rho(&self) -> Digest {
		rho(&self.rseed)
	}

	pub fn rcm(&self) -> Digest {
		rcm(&self.rseed)
	}

	pub fn inner(&self) -> Digest {
		inner(&self.owner_tag, &self.rho(), &self.rcm())
	}

	pub fn cm(&self) -> Digest {
		commit_inner(self.value, &self.inner())
	}

	pub fn commitment(&self) -> Commitment {
		commit(self.value, &self.owner_tag, &self.rseed)
	}

	pub fn plaintext(&self) -> [u8; PLAINTEXT_LEN] {
		plaintext(self.value, &self.rseed, &self.memo)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn memos_round_trip() {
		let m = memo_from_text("").unwrap();
		assert_eq!(m[0], NO_MEMO);
		assert!(memo_payload(&m).is_empty());
		let m = memo_from_text("hello").unwrap();
		assert_eq!(memo_payload(&m), b"hello");
		assert!(memo_from_text(&"x".repeat(257)).is_none());
	}

	#[test]
	fn plaintext_round_trips_and_commitment_parts_agree() {
		let n = Note { value: 42, owner_tag: [7; 8], rseed: [9; 32], memo: memo_from_text("hi").unwrap() };
		let pt = n.plaintext();
		assert_eq!(parse_plaintext(&pt), Some((42, [9; 32], n.memo)));
		let c = n.commitment();
		assert_eq!(c.cm, n.cm());
		assert_eq!(c.cm, commit_inner(42, &c.inner));
		assert_ne!(nullifier(&[1; 8], &c.rho, 0), nullifier(&[1; 8], &c.rho, 1));
	}
}
