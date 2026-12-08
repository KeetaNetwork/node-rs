//! Canonical encodings of SPEC b. Every parser rejects non-canonical input.

use crate::{Digest, P};

pub const fn is_canonical(x: u32) -> bool {
	x < P
}

pub fn felt_from_bytes(b: &[u8]) -> Option<u32> {
	let b: [u8; 4] = b.try_into().ok()?;
	let x = u32::from_le_bytes(b);
	is_canonical(x).then_some(x)
}

pub fn digest_from_bytes(b: &[u8; 32]) -> Option<Digest> {
	let mut d = [0u32; 8];
	for (i, x) in d.iter_mut().enumerate() {
		*x = felt_from_bytes(&b[4 * i..4 * i + 4])?;
	}
	Some(d)
}

pub fn digest_from_slice(b: &[u8]) -> Option<Digest> {
	digest_from_bytes(b.try_into().ok()?)
}

pub fn digest_to_bytes(d: &Digest) -> [u8; 32] {
	let mut b = [0u8; 32];
	for (i, x) in d.iter().enumerate() {
		b[4 * i..4 * i + 4].copy_from_slice(&x.to_le_bytes());
	}
	b
}

pub const fn limbs_u64(v: u64) -> [u32; 4] {
	[(v & 0xffff) as u32, ((v >> 16) & 0xffff) as u32, ((v >> 32) & 0xffff) as u32, (v >> 48) as u32]
}

pub const fn limbs_u32(v: u32) -> [u32; 2] {
	[v & 0xffff, v >> 16]
}

/// 64 bytes to 8 elements: u64 LE of each 8-byte chunk, reduced mod p.
pub fn wide(b: &[u8; 64]) -> Digest {
	let mut d = [0u32; 8];
	for (i, x) in d.iter_mut().enumerate() {
		let mut c = [0u8; 8];
		c.copy_from_slice(&b[8 * i..8 * i + 8]);
		*x = (u64::from_le_bytes(c) % u64::from(P)) as u32;
	}
	d
}

/// A 32-byte SHA-256 digest as 16 elements, two bytes each, little endian.
pub fn sha_to_felts(d: &[u8; 32]) -> [u32; 16] {
	let mut out = [0u32; 16];
	for (i, x) in out.iter_mut().enumerate() {
		*x = u32::from(d[2 * i]) | (u32::from(d[2 * i + 1]) << 8);
	}
	out
}

pub fn felts_to_bytes(x: &[u32], out: &mut [u8]) {
	for (i, v) in x.iter().enumerate() {
		out[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
	}
}

/// `u16 BE length || x`.
pub fn lp(x: &[u8], out: &mut alloc::vec::Vec<u8>) {
	let n = u16::try_from(x.len()).expect("length-prefixed value over 65535 bytes");
	out.extend_from_slice(&n.to_be_bytes());
	out.extend_from_slice(x);
}

/// 64 lowercase hex characters to 32 bytes, at compile time.
pub const fn hex32(s: &str) -> [u8; 32] {
	const fn nib(c: u8) -> u8 {
		match c {
			b'0'..=b'9' => c - b'0',
			b'a'..=b'f' => c - b'a' + 10,
			_ => panic!("bad hex"),
		}
	}
	let b = s.as_bytes();
	assert!(b.len() == 64);
	let mut out = [0u8; 32];
	let mut i = 0;
	while i < 32 {
		out[i] = (nib(b[2 * i]) << 4) | nib(b[2 * i + 1]);
		i += 1;
	}
	out
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn digests_round_trip_and_refuse_non_canonical() {
		let d = [0, 1, 2, P - 1, 5, 6, 7, 8];
		assert_eq!(digest_from_bytes(&digest_to_bytes(&d)), Some(d));
		let mut b = digest_to_bytes(&d);
		b[12..16].copy_from_slice(&P.to_le_bytes());
		assert_eq!(digest_from_bytes(&b), None);
		b[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
		assert_eq!(digest_from_bytes(&b), None);
	}

	#[test]
	fn limbs_split_values() {
		assert_eq!(limbs_u64(0x1234_5678_9abc_def0), [0xdef0, 0x9abc, 0x5678, 0x1234]);
		assert_eq!(limbs_u64(u64::MAX), [0xffff; 4]);
		assert_eq!(limbs_u32(0xdead_beef), [0xbeef, 0xdead]);
	}

	#[test]
	fn wide_reduces() {
		let mut b = [0u8; 64];
		b[..8].copy_from_slice(&u64::MAX.to_le_bytes());
		b[8..16].copy_from_slice(&u64::from(P).to_le_bytes());
		let d = wide(&b);
		assert_eq!(d[0], (u64::MAX % u64::from(P)) as u32);
		assert_eq!(d[1], 0);
	}
}
