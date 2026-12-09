//! `p3_field::external`'s hook: KoalaBear extension arithmetic through `keeta_koalabear` on sBPF.
//!
//! The host takes canonical elements, and Plonky3 keeps Montgomery forms (`x * 2^32 mod p`). Fed Montgomery
//! forms as they are, a product comes back with one factor of 2^32 too many and an inverse with two too
//! few; each output word is corrected by one multiplication mod p.

use core::any::TypeId;

#[cfg(target_os = "solana")]
use super::{Challenge, P, Val};

/// `2^64 mod p`: an inverse of a Montgomery form times this is the Montgomery form of the inverse.
#[cfg(target_os = "solana")]
const MONTGOMERY_SQUARE: u64 = 0x17f7_efe4;

#[cfg(target_os = "solana")]
fn rescale(words: &mut [u32], factor: u64) {
	for word in words {
		*word = (u64::from(*word) * factor % u64::from(P)) as u32;
	}
}

/// # Safety
///
/// `p3_field::external`'s contract: the pointers hold the elements `op` reads and writes for `n`, of the
/// types the `TypeId`s name, and `out` overlaps neither input.
#[unsafe(no_mangle)]
pub unsafe fn p3_field_external_op(
	op: u8,
	base: TypeId,
	ext: TypeId,
	out: *mut u8,
	a: *const u8,
	b: *const u8,
	n: usize,
) -> bool {
	#[cfg(target_os = "solana")]
	{
		use alloc::vec::Vec;
		use keetanetwork_contract_std::abi::zk::{EXT, MAX_N, op as host};
		use keetanetwork_contract_std::zk::koalabear;
		use p3_field::external::{DOT, DOT_BASE, INVERSE, MUL_BASE, SCALE};

		use super::MONTGOMERY_INVERSE;

		if n == 0 || n > MAX_N {
			return false;
		}
		let extension = ext == TypeId::of::<Challenge>();
		let over_base = extension && base == TypeId::of::<Val>();
		// SAFETY (every arm): `Val` and `Challenge` are `repr(transparent)` over one and `EXT` Montgomery
		// `u32` words, as the `TypeId`s confirm, and the caller passes as many as each arm reads or writes.
		let words = |pointer: *const u8, len: usize| unsafe { core::slice::from_raw_parts(pointer.cast::<u32>(), len) };
		let out_words = |len: usize| unsafe { core::slice::from_raw_parts_mut(out.cast::<u32>(), len) };
		match op {
			DOT_BASE | DOT if over_base => {
				let (code, b_len) = if op == DOT_BASE {
					(host::EXT_DOT_BASE, n)
				} else {
					(host::EXT_DOT, n * EXT)
				};
				let out = out_words(EXT);
				koalabear(code, out, words(a, n * EXT), words(b, b_len), n);
				rescale(out, MONTGOMERY_INVERSE);
			}
			MUL_BASE if over_base => {
				let out = out_words(n * EXT);
				koalabear(host::EXT_MUL_BASE, out, words(a, n * EXT), words(b, n), n);
				rescale(out, MONTGOMERY_INVERSE);
			}
			SCALE if extension => {
				// The factor in canonical form, so that each product is already a Montgomery form.
				let mut factor = [0u32; EXT];
				factor.copy_from_slice(words(b, EXT));
				rescale(&mut factor, MONTGOMERY_INVERSE);
				let factors: Vec<u32> = factor.iter().copied().cycle().take(n * EXT).collect();
				koalabear(host::EXT_MUL, out_words(n * EXT), words(a, n * EXT), &factors, n);
			}
			INVERSE if extension => {
				let out = out_words(n * EXT);
				koalabear(host::EXT_INV, out, words(a, n * EXT), &[], n);
				rescale(out, MONTGOMERY_SQUARE);
			}
			INVERSE if ext == TypeId::of::<Val>() => {
				let out = out_words(n);
				koalabear(host::BASE_INV, out, words(a, n), &[], n);
				rescale(out, MONTGOMERY_SQUARE);
			}
			_ => return false,
		}
		true
	}
	#[cfg(not(target_os = "solana"))]
	{
		let _ = (op, base, ext, out, a, b, n);
		false
	}
}
