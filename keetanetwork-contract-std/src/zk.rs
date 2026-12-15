//! Poseidon2 and KoalaBear arithmetic computed by the engine, for
//! hash-based proofs and commitment trees (see [`crate::abi::zk`]).
//!
//! Each function checks its slices' lengths and panics if they do not fit
//! the counts: that is a bug in the contract. The engine aborts the call on
//! an element that is not below [`P`](crate::abi::zk::P), a count out of
//! range, a zero to invert and overlapping outputs.

#![allow(unsafe_code)]

use crate::abi::zk::{op, DIGEST, EXT, FOLD_PARAMS, WIDTH};
use crate::sys;

/// A Poseidon2 digest.
pub type Digest = [u32; DIGEST];

/// Permute each 16-element state of `states` in place.
pub fn poseidon2_permute(states: &mut [u32]) {
	assert!(states.len().is_multiple_of(WIDTH));
	// SAFETY: `states` is live and writable for its whole length.
	unsafe { sys::keeta_poseidon2_permute(states.as_mut_ptr(), (states.len() / WIDTH) as u64) };
}

/// Compress each pair of digests of `input` (16 elements: the left digest,
/// then the right) into a digest of `out`.
pub fn poseidon2_compress(input: &[u32], out: &mut [u32]) {
	assert!(input.len().is_multiple_of(2 * DIGEST) && out.len() * 2 == input.len());
	// SAFETY: both slices are live; `out` has a digest for each pair.
	unsafe { sys::keeta_poseidon2_compress(input.as_ptr(), (input.len() / (2 * DIGEST)) as u64, out.as_mut_ptr()) };
}

/// Compress each pair of digests of `buffer`, writing the digests to its
/// first half (one Merkle tree layer to the next).
pub fn poseidon2_compress_in_place(buffer: &mut [u32]) {
	assert!(buffer.len().is_multiple_of(2 * DIGEST));
	let pointer = buffer.as_mut_ptr();
	// SAFETY: the engine reads every pair before it writes any digest, and
	// allows the output to start exactly where the input does.
	unsafe { sys::keeta_poseidon2_compress(pointer, (buffer.len() / (2 * DIGEST)) as u64, pointer) };
}

/// The Poseidon2 sponge hash of `input` under the domain tag `domain`.
pub fn poseidon2_hash(domain: u32, input: &[u32]) -> Digest {
	let mut out = [0; DIGEST];
	// SAFETY: `input` is live; `out` has room for a digest.
	unsafe { sys::keeta_poseidon2_hash(domain as u64, input.as_ptr(), input.len() as u64, out.as_mut_ptr()) };
	out
}

/// Every node of a Merkle path, from the leaf up: `path` is the leaf then
/// one sibling per level, and `out` gets as many digests. At level `k`, bit
/// `k` of `index` set means the node is the right child.
pub fn poseidon2_merkle(path: &[u32], index: u64, out: &mut [u32]) {
	assert!(path.len().is_multiple_of(DIGEST) && path.len() >= 2 * DIGEST && out.len() == path.len());
	let depth = (path.len() / DIGEST - 1) as u64;
	// SAFETY: both slices are live and `out` is as long as `path`.
	unsafe { sys::keeta_poseidon2_merkle(path.as_ptr(), index, depth, out.as_mut_ptr()) };
}

/// Elements of `out`, `a` and `b` that `op` reads or writes for `n`, and
/// whether it works element by element (so `out` may be `a`).
fn shape(op: u64, n: usize) -> (usize, usize, usize, bool) {
	match op {
		op::EXT_ADD | op::EXT_SUB | op::EXT_MUL => (n * EXT, n * EXT, n * EXT, true),
		op::EXT_MUL_BASE => (n * EXT, n * EXT, n, true),
		op::EXT_INV => (n * EXT, n * EXT, 0, true),
		op::EXT_DOT_BASE => (EXT, n * EXT, n, false),
		op::EXT_DOT => (EXT, n * EXT, n * EXT, false),
		op::BASE_INV => (n, n, 0, true),
		// The rows' length depends on their arities; the engine checks it.
		op::FRI_FOLD => (n * EXT, 0, n * FOLD_PARAMS, false),
		_ => panic!("unknown keeta_koalabear operation"),
	}
}

/// `keeta_koalabear`'s `op` over `n` elements: `out = op(a, b)`.
pub fn koalabear(op: u64, out: &mut [u32], a: &[u32], b: &[u32], n: usize) {
	let (out_len, a_len, b_len, _) = shape(op, n);
	assert!(out.len() >= out_len && a.len() >= a_len && b.len() >= b_len);
	// SAFETY: each slice is at least as long as the engine reads or writes.
	unsafe { sys::keeta_koalabear(op, out.as_mut_ptr(), a.as_ptr(), b.as_ptr(), n as u64) };
}

/// An element-by-element `keeta_koalabear` operation in place:
/// `a = op(a, b)`.
pub fn koalabear_in_place(op: u64, a: &mut [u32], b: &[u32], n: usize) {
	let (_, a_len, b_len, elementwise) = shape(op, n);
	assert!(elementwise && a.len() >= a_len && b.len() >= b_len);
	let pointer = a.as_mut_ptr();
	// SAFETY: the engine reads every input before it writes, and allows the
	// output of an element-by-element operation to be exactly `a`.
	unsafe { sys::keeta_koalabear(op, pointer, pointer, b.as_ptr(), n as u64) };
}

#[cfg(test)]
mod tests {
	use std::cell::RefCell;
	use std::rc::Rc;

	use super::*;
	use crate::abi::syscall;
	use crate::sys::mock::with_host;

	#[test]
	fn wrappers_pass_counts_and_pointers() {
		let calls = Rc::new(RefCell::new(Vec::new()));
		let seen = calls.clone();
		let mut states = [0u32; 32];
		let mut buffer = [0u32; 64];
		let mut ext = [0u32; 10];
		with_host(
			move |name, args| {
				seen.borrow_mut().push((name.to_string(), args.to_vec()));
				0
			},
			|| {
				poseidon2_permute(&mut states);
				poseidon2_compress_in_place(&mut buffer);
				poseidon2_hash(7, &[1, 2, 3]);
				koalabear_in_place(op::EXT_MUL, &mut ext, &[0; 10], 2);
			},
		);
		let calls = calls.borrow();
		assert_eq!(calls[0].0, syscall::POSEIDON2_PERMUTE);
		assert_eq!(calls[0].1[1], 2);
		assert_eq!(calls[1].0, syscall::POSEIDON2_COMPRESS);
		assert_eq!((calls[1].1[1], calls[1].1[0] == calls[1].1[2]), (4, true));
		assert_eq!(calls[2].0, syscall::POSEIDON2_HASH);
		assert_eq!((calls[2].1[0], calls[2].1[2]), (7, 3));
		assert_eq!(calls[3].0, syscall::KOALABEAR);
		assert_eq!((calls[3].1[0], calls[3].1[1] == calls[3].1[2], calls[3].1[4]), (op::EXT_MUL, true, 2));
	}

	#[test]
	#[should_panic]
	fn short_slices_panic() {
		koalabear(op::EXT_MUL, &mut [0; 5], &[0; 5], &[0; 5], 2);
	}
}
