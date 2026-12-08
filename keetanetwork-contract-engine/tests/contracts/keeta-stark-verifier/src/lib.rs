//! A Plonky3 STARK verifier as a contract: the shielded pool's proof system
//! (SPEC a), checking proofs of the stand-in AIR ([`air`]) until the spend
//! circuit replaces it.
//!
//! Instruction data: the 64 public values (`u32` LE, each below p), then the
//! proof (`postcard`). It returns nothing; any failure fails the call. Every
//! FRI parameter is a constant here; the proof only carries `degree_bits`,
//! which must match.

#![allow(unsafe_code)]

extern crate alloc;

pub mod air;

use alloc::vec::Vec;

#[cfg(target_os = "solana")]
use keetanetwork_contract_std::{bail, Context, ContractResult};
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
use p3_fri::FriParameters;
use p3_koala_bear::KoalaBear;
use p3_symmetric::{CompressionFunctionFromHasher, CryptographicHasher};
use p3_uni_stark::{verify, Proof, StarkConfig};
use rand::rngs::StdRng;
use rand::SeedableRng;

use crate::air::{StandInAir, PUBLIC_VALUES};

type Val = KoalaBear;
type Challenge = QuinticTrinomialExtensionField<Val>;

const LOG_BLOWUP: usize = 10;
const MAX_LOG_ARITY: usize = 3;
const LOG_FINAL_POLY_LEN: usize = 6;
const NUM_QUERIES: usize = 13;
const NUM_RANDOM_CODEWORDS: usize = 5;
const CAP_HEIGHT: usize = 0;
/// 2^7 rows, doubled by the zero-knowledge padding.
const DEGREE_BITS: usize = air::LOG_ROWS + 1;

/// The configuration, as SPEC a writes it; its SHA-256 starts the transcript.
pub const DESCRIPTOR: &str = include_str!("../descriptor.txt");

/// SHA-256 through `keeta_sha256` (computed directly off-chain).
#[derive(Clone, Copy, Default)]
pub struct KeetaSha256;

impl CryptographicHasher<u8, [u8; 32]> for KeetaSha256 {
	fn hash_iter<I: IntoIterator<Item = u8>>(&self, input: I) -> [u8; 32] {
		let bytes: Vec<u8> = input.into_iter().collect();
		keetanetwork_contract_std::sha256(&[&bytes])
	}

	fn hash_iter_slices<'a, I: IntoIterator<Item = &'a [u8]>>(&self, input: I) -> [u8; 32] {
		let parts: Vec<&[u8]> = input.into_iter().collect();
		if parts.len() <= 64 {
			keetanetwork_contract_std::sha256(&parts)
		} else {
			keetanetwork_contract_std::sha256(&[&parts.concat()])
		}
	}

	fn hash_slice(&self, input: &[u8]) -> [u8; 32] {
		keetanetwork_contract_std::sha256(&[input])
	}
}

/// The leaf hash of `SerializingHasher<KeetaSha256>` (SHA-256 of each
/// element's Montgomery `u32`, little-endian), hashing the opened rows in
/// place instead of collecting them byte by byte.
#[derive(Clone, Copy, Default)]
pub struct FieldSha256;

const _: () = assert!(cfg!(target_endian = "little") && core::mem::size_of::<Val>() == 4);

fn as_bytes(values: &[Val]) -> &[u8] {
	// SAFETY: `KoalaBear` is `repr(transparent)` over the Montgomery `u32`
	// that `SerializingHasher` serializes, and the target is little-endian.
	unsafe { core::slice::from_raw_parts(values.as_ptr().cast(), core::mem::size_of_val(values)) }
}

impl CryptographicHasher<Val, [u8; 32]> for FieldSha256 {
	fn hash_iter<I: IntoIterator<Item = Val>>(&self, input: I) -> [u8; 32] {
		let values: Vec<Val> = input.into_iter().collect();
		self.hash_slice(&values)
	}

	fn hash_iter_slices<'a, I: IntoIterator<Item = &'a [Val]>>(&self, input: I) -> [u8; 32] {
		let parts: Vec<&[u8]> = input.into_iter().map(as_bytes).collect();
		KeetaSha256.hash_iter_slices(parts)
	}

	fn hash_slice(&self, input: &[Val]) -> [u8; 32] {
		keetanetwork_contract_std::sha256(&[as_bytes(input)])
	}
}

type Compress = CompressionFunctionFromHasher<KeetaSha256, 2, 32>;
type ValMmcs = p3_merkle_tree::MerkleTreeHidingMmcs<Val, u8, FieldSha256, Compress, StdRng, 2, 32, 5>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type Pcs = p3_fri::HidingFriPcs<Val, Radix2DitParallel<Val>, ValMmcs, ChallengeMmcs, StdRng>;
type Challenger = SerializingChallenger32<Val, HashChallenger<u8, KeetaSha256, 32>>;
type Config = StarkConfig<Pcs, Challenge, Challenger>;

#[inline(never)]
fn config() -> Config {
	let mmcs = ValMmcs::new(FieldSha256, Compress::new(KeetaSha256), CAP_HEIGHT, StdRng::seed_from_u64(0));
	let fri = FriParameters {
		log_blowup: LOG_BLOWUP,
		log_final_poly_len: LOG_FINAL_POLY_LEN,
		max_log_arity: MAX_LOG_ARITY,
		num_queries: NUM_QUERIES,
		batch_proof_of_work_bits: 0,
		commit_proof_of_work_bits: 0,
		query_proof_of_work_bits: 0,
		mmcs: ChallengeMmcs::new(mmcs.clone()),
	};
	let dimension = <Challenge as BasedVectorSpace<Val>>::DIMENSION;
	debug_assert_eq!(dimension, NUM_RANDOM_CODEWORDS);
	let pcs = Pcs::new::<Challenge>(Radix2DitParallel::default(), mmcs, fri, dimension, StdRng::seed_from_u64(0));
	let config_hash = keetanetwork_contract_std::sha256(&[DESCRIPTOR.as_bytes()]);
	Config::new(pcs, Challenger::from_hasher(config_hash.to_vec(), KeetaSha256))
}

/// Check `proof` of the stand-in AIR against the public values `public`
/// (instruction data layout).
pub fn check(data: &[u8]) -> Result<(), &'static str> {
	if data.len() < 4 * PUBLIC_VALUES {
		return Err("verifier: bad public values");
	}
	let (public_bytes, proof_bytes) = data.split_at(4 * PUBLIC_VALUES);
	let mut public = Vec::with_capacity(PUBLIC_VALUES);
	for word in public_bytes.chunks_exact(4) {
		let value = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
		if value >= keetanetwork_contract_std::abi::zk::P {
			return Err("verifier: bad public values");
		}
		public.push(Val::from_u32(value));
	}
	let proof: Proof<Config> = match postcard::take_from_bytes(proof_bytes) {
		Ok((proof, [])) => proof,
		_ => return Err("verifier: bad proof encoding"),
	};
	if proof.degree_bits != DEGREE_BITS {
		return Err("verifier: wrong trace size");
	}
	verify(&config(), &StandInAir, &proof, &public).map_err(|_| "verifier: proof rejected")
}

/// `2^-32 mod p`: a product of two Montgomery forms (`aR * bR`) times this
/// is the Montgomery form of `ab`.
const MONTGOMERY_INVERSE: u64 = 0x3f01_0000;

/// The DEEP linear combinations of `p3_fri::verifier::open_inputs` through
/// `keeta_koalabear`'s `EXT_DOT_BASE`, fed the Montgomery forms directly.
///
/// # Safety
///
/// `p3_fri`'s contract: the pointers hold `n` challenges, `n` values and one
/// challenge of the types the `TypeId`s name.
#[no_mangle]
pub unsafe fn p3_fri_external_lc(
	val: core::any::TypeId,
	challenge: core::any::TypeId,
	coeffs: *const u8,
	values: *const u8,
	n: usize,
	out: *mut u8,
) -> bool {
	use core::any::TypeId;
	use keetanetwork_contract_std::abi::zk::{op, EXT, MAX_N, P};
	if !cfg!(target_os = "solana") || val != TypeId::of::<Val>() || challenge != TypeId::of::<Challenge>() || n > MAX_N
	{
		return false;
	}
	const _: () = assert!(core::mem::size_of::<Challenge>() == 4 * EXT);
	// SAFETY: `Val` and `Challenge` are `repr(transparent)` over their
	// Montgomery `u32` words (one and five), as the `TypeId`s confirm.
	let (coeffs, values, out) = unsafe {
		(
			core::slice::from_raw_parts(coeffs.cast::<u32>(), n * EXT),
			core::slice::from_raw_parts(values.cast::<u32>(), n),
			core::slice::from_raw_parts_mut(out.cast::<u32>(), EXT),
		)
	};
	keetanetwork_contract_std::zk::koalabear(op::EXT_DOT_BASE, out, coeffs, values, n);
	for word in out.iter_mut() {
		*word = (*word as u64 * MONTGOMERY_INVERSE % P as u64) as u32;
	}
	true
}

#[cfg(test)]
mod tests {
	use p3_symmetric::SerializingHasher;

	use super::*;

	#[test]
	fn the_leaf_hash_is_the_serializing_hash() {
		let values: Vec<Val> = (0..37u32)
			.map(|i| Val::from_u32(i.wrapping_mul(0x9e37_79b9) % 0x7f00_0001))
			.collect();
		let reference = SerializingHasher::new(KeetaSha256);
		let expected: [u8; 32] = reference.hash_iter_slices([&values[..5], &values[5..]]);
		assert_eq!(FieldSha256.hash_iter_slices([&values[..5], &values[5..]]), expected);
		assert_eq!(FieldSha256.hash_slice(&values), expected);
		assert_eq!(FieldSha256.hash_iter(values.iter().copied()), expected);
	}
}

#[cfg(target_os = "solana")]
fn process(ctx: &mut Context) -> ContractResult {
	if let Err(message) = check(ctx.data) {
		bail!(message);
	}
	Ok(())
}

/// A freeing allocator inside the engine's 256 KiB heap: the SDK's bump
/// allocator never frees, and verification allocates more than the heap
/// holds over its run. Segregated free lists, four size classes per power
/// of two (16 B to 256 KiB), a bump pointer for fresh blocks; freeing or
/// growing the topmost block moves the bump pointer. Its state lives in the
/// heap's first words (contracts have no writable statics).
#[cfg(target_os = "solana")]
mod heap {
	use core::alloc::{GlobalAlloc, Layout};

	const START: usize = keetanetwork_contract_std::abi::HEAP_START as usize;
	const END: usize = START + keetanetwork_contract_std::abi::HEAP_SIZE;
	const CLASSES: usize = 52;
	/// Word 0: the bump pointer; words 1 and on: the free lists' heads.
	const HEADER: usize = 8 * (1 + CLASSES);

	fn word(i: usize) -> *mut usize {
		(START + 8 * i) as *mut usize
	}

	fn class(size: usize) -> (usize, usize) {
		let size = size.max(16);
		if size <= 64 {
			let rounded = (size + 15) & !15;
			(rounded / 16 - 1, rounded)
		} else {
			let log = (usize::BITS - 1 - (size - 1).leading_zeros()) as usize;
			let step = 1usize << (log - 2);
			let rounded = (size + step - 1) & !(step - 1);
			(4 + (log - 6) * 4 + (rounded / step - 5), rounded)
		}
	}

	unsafe fn bump(size: usize, align: usize) -> *mut u8 {
		unsafe {
			let current = match *word(0) {
				0 => START + HEADER,
				top => top,
			};
			let start = (current + align - 1) & !(align - 1);
			if start + size > END {
				return core::ptr::null_mut();
			}
			*word(0) = start + size;
			start as *mut u8
		}
	}

	pub struct FreeLists;

	unsafe impl GlobalAlloc for FreeLists {
		unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
			let (class, size) = class(layout.size());
			if class >= CLASSES {
				return core::ptr::null_mut();
			}
			let align = layout.align().max(16);
			unsafe {
				let head = word(1 + class);
				let free = *head;
				if free != 0 && free & (align - 1) == 0 {
					*head = *(free as *const usize);
					return free as *mut u8;
				}
				bump(size, align)
			}
		}

		unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
			let (class, size) = class(layout.size());
			unsafe {
				if pointer as usize + size == *word(0) {
					*word(0) = pointer as usize;
					return;
				}
				let head = word(1 + class);
				*(pointer as *mut usize) = *head;
				*head = pointer as usize;
			}
		}

		unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
			let (_, old) = class(layout.size());
			let (new_class, new) = class(new_size);
			if new_class >= CLASSES {
				return core::ptr::null_mut();
			}
			if new == old {
				return pointer;
			}
			unsafe {
				if pointer as usize + old == *word(0) && pointer as usize + new <= END {
					*word(0) = pointer as usize + new;
					return pointer;
				}
				let moved = self.alloc(Layout::from_size_align_unchecked(new_size, layout.align()));
				if !moved.is_null() {
					core::ptr::copy_nonoverlapping(pointer, moved, layout.size().min(new_size));
					self.dealloc(pointer, layout);
				}
				moved
			}
		}
	}
}

#[cfg(target_os = "solana")]
#[global_allocator]
static ALLOCATOR: heap::FreeLists = heap::FreeLists;

#[cfg(target_os = "solana")]
#[no_mangle]
pub unsafe extern "C" fn entrypoint(input: *mut u8) -> u64 {
	unsafe { keetanetwork_contract_std::run(input, process) }
}

#[cfg(target_os = "solana")]
#[no_mangle]
fn custom_panic(info: &core::panic::PanicInfo<'_>) {
	keetanetwork_contract_std::report_panic(info)
}
