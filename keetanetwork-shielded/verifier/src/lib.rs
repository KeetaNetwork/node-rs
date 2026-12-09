//! Verifies `keeta-spend-v1` proofs at the pool's configuration (SPEC a). Every parameter is a constant here; a
//! proof only carries `degree_bits`, which must match. On sBPF, SHA-256 runs through `keeta_sha256`.

#![no_std]
#![cfg_attr(not(any(target_os = "solana", feature = "contract")), forbid(unsafe_code))]

extern crate alloc;

use alloc::vec::Vec;

use keetanetwork_shielded_air::{DEGREE_BITS, PUBLIC_VALUES, SpendAir};
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
use p3_fri::FriParameters;
use p3_koala_bear::KoalaBear;
#[cfg(not(target_os = "solana"))]
use p3_symmetric::SerializingHasher;
use p3_symmetric::{CompressionFunctionFromHasher, CryptographicHasher};
#[cfg(not(feature = "contract"))] use p3_uni_stark::Proof; use p3_uni_stark::StarkConfig;
use rand::SeedableRng;
use rand::rngs::StdRng;

pub use keetanetwork_shielded_core::config::CONFIG_HASH;

pub type Val = KoalaBear;
pub type Challenge = QuinticTrinomialExtensionField<Val>;

pub const LOG_BLOWUP: usize = 10;
pub const MAX_LOG_ARITY: usize = 3;
pub const LOG_FINAL_POLY_LEN: usize = 6;
pub const NUM_QUERIES: usize = 13;
pub const NUM_RANDOM_CODEWORDS: usize = 5;
pub const CAP_HEIGHT: usize = 0;
pub const PV_BYTES: usize = 4 * PUBLIC_VALUES;
const P: u32 = keetanetwork_shielded_air::P;

/// SHA-256: `keeta_sha256` on sBPF, Plonky3's implementation elsewhere.
#[derive(Clone, Copy, Debug, Default)]
pub struct Sha256;

#[cfg(not(target_os = "solana"))]
impl CryptographicHasher<u8, [u8; 32]> for Sha256 {
	fn hash_iter<I: IntoIterator<Item = u8>>(&self, input: I) -> [u8; 32] {
		p3_sha256::Sha256.hash_iter(input)
	}

	fn hash_iter_slices<'a, I: IntoIterator<Item = &'a [u8]>>(&self, input: I) -> [u8; 32] {
		p3_sha256::Sha256.hash_iter_slices(input)
	}

	fn hash_slice(&self, input: &[u8]) -> [u8; 32] {
		p3_sha256::Sha256.hash_slice(input)
	}
}

#[cfg(target_os = "solana")]
impl CryptographicHasher<u8, [u8; 32]> for Sha256 {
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

#[cfg(not(target_os = "solana"))]
pub type FieldHash = SerializingHasher<Sha256>;
#[cfg(target_os = "solana")]
pub type FieldHash = onchain::FieldSha256;
pub type Compress = CompressionFunctionFromHasher<Sha256, 2, 32>;
pub type ValMmcs = p3_merkle_tree::MerkleTreeHidingMmcs<Val, u8, FieldHash, Compress, StdRng, 2, 32, 5>;
pub type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
pub type Pcs = p3_fri::HidingFriPcs<Val, Radix2DitParallel<Val>, ValMmcs, ChallengeMmcs, StdRng>;
pub type Challenger = SerializingChallenger32<Val, HashChallenger<u8, Sha256, 32>>;
pub type Config = StarkConfig<Pcs, Challenge, Challenger>;

/// The configuration with these generator seeds: fresh random ones to prove (SPEC a), any to verify (the
/// verifier never draws from them).
#[inline(never)]
pub fn config(pcs_seed: [u8; 32], mmcs_seed: [u8; 32]) -> Config {
	#[cfg(not(target_os = "solana"))]
	let leaves = FieldHash::new(Sha256);
	#[cfg(target_os = "solana")]
	let leaves = onchain::FieldSha256;
	let mmcs = ValMmcs::new(leaves, Compress::new(Sha256), CAP_HEIGHT, StdRng::from_seed(mmcs_seed));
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
	let pcs = Pcs::new::<Challenge>(Radix2DitParallel::default(), mmcs, fri, dimension, StdRng::from_seed(pcs_seed));
	Config::new(pcs, Challenger::from_hasher(CONFIG_HASH.to_vec(), Sha256))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
	BadPublicValues,
	BadProofEncoding,
	WrongTraceSize,
	ProofRejected,
}

impl VerifyError {
	/// The verifier contract's error text (SPEC g).
	pub const fn message(self) -> &'static str {
		match self {
			Self::BadPublicValues => "verifier: bad public values",
			Self::BadProofEncoding => "verifier: bad proof encoding",
			Self::WrongTraceSize => "verifier: wrong trace size",
			Self::ProofRejected => "verifier: proof rejected",
		}
	}
}

/// Verify `proof` (postcard, no trailing bytes) against the 64 public values.
pub fn verify_spend(pv: &[u32; PUBLIC_VALUES], proof: &[u8]) -> Result<(), VerifyError> {
	if pv.iter().any(|&x| x >= P) {
		return Err(VerifyError::BadPublicValues);
	}
	let public: Vec<Val> = pv.iter().map(|&x| Val::from_u32(x)).collect();
	#[cfg(not(feature = "contract"))] let proof: Proof<Config> = match postcard::take_from_bytes(proof) {
		Ok((proof, [])) => proof,
		_ => return Err(VerifyError::BadProofEncoding),
	}; #[cfg(feature = "contract")] let proof = decode::proof(proof)?;
	if proof.degree_bits != DEGREE_BITS {
		return Err(VerifyError::WrongTraceSize);
	}
	p3_uni_stark::verify(&config([0; 32], [0; 32]), &SpendAir, &proof, &public).map_err(|_| VerifyError::ProofRejected)
}

/// The public values in the verifier contract's layout: 64 x u32 LE.
pub fn public_values_from_bytes(b: &[u8]) -> Result<[u32; PUBLIC_VALUES], VerifyError> {
	if b.len() != PV_BYTES {
		return Err(VerifyError::BadPublicValues);
	}
	let mut pv = [0u32; PUBLIC_VALUES];
	for (x, word) in pv.iter_mut().zip(b.chunks_exact(4)) {
		*x = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
		if *x >= P {
			return Err(VerifyError::BadPublicValues);
		}
	}
	Ok(pv)
}

/// Verify the verifier contract's instruction data: the public values (256 bytes), then the proof.
pub fn check(data: &[u8]) -> Result<(), VerifyError> {
	if data.len() < PV_BYTES {
		return Err(VerifyError::BadPublicValues);
	}
	let (public, proof) = data.split_at(PV_BYTES);
	verify_spend(&public_values_from_bytes(public)?, proof)
}

/// The verifier contract's shortcuts: leaf hashes over the opened rows in place, and the DEEP combinations
/// through `keeta_koalabear` (`EXT_DOT_BASE`). Neither changes a result.
#[cfg(target_os = "solana")]
mod onchain {
	use super::{Sha256, Val};
	use alloc::vec::Vec;
	use p3_symmetric::CryptographicHasher;

	/// The leaf hash of `SerializingHasher<Sha256>`: SHA-256 of each element's Montgomery `u32`, little-endian.
	#[derive(Clone, Copy, Debug, Default)]
	pub struct FieldSha256;

	const _: () = assert!(cfg!(target_endian = "little") && core::mem::size_of::<Val>() == 4);

	fn as_bytes(values: &[Val]) -> &[u8] {
		// SAFETY: `KoalaBear` is `repr(transparent)` over the Montgomery `u32` that `SerializingHasher`
		// serializes, and the target is little-endian.
		unsafe { core::slice::from_raw_parts(values.as_ptr().cast(), core::mem::size_of_val(values)) }
	}

	impl CryptographicHasher<Val, [u8; 32]> for FieldSha256 {
		fn hash_iter<I: IntoIterator<Item = Val>>(&self, input: I) -> [u8; 32] {
			let values: Vec<Val> = input.into_iter().collect();
			self.hash_slice(&values)
		}

		fn hash_iter_slices<'a, I: IntoIterator<Item = &'a [Val]>>(&self, input: I) -> [u8; 32] {
			let parts: Vec<&[u8]> = input.into_iter().map(as_bytes).collect();
			Sha256.hash_iter_slices(parts)
		}

		fn hash_slice(&self, input: &[Val]) -> [u8; 32] {
			keetanetwork_contract_std::sha256(&[as_bytes(input)])
		}
	}
}

/// `2^-32 mod p`: a product of two Montgomery forms times this is the Montgomery form of the product.
#[cfg(feature = "contract")]
const MONTGOMERY_INVERSE: u64 = 0x3f01_0000;

/// `p3_fri`'s hook for its DEEP linear combinations: `keeta_koalabear` `EXT_DOT_BASE` on sBPF, fed the
/// Montgomery forms directly; elsewhere it declines and `p3_fri` computes them itself.
///
/// # Safety
///
/// `p3_fri`'s contract: the pointers hold `n` challenges, `n` values and one challenge of the types the
/// `TypeId`s name.
#[cfg(feature = "contract")]
#[unsafe(no_mangle)]
pub unsafe fn p3_fri_external_lc(
	val: core::any::TypeId,
	challenge: core::any::TypeId,
	coeffs: *const u8,
	values: *const u8,
	n: usize,
	out: *mut u8,
) -> bool {
	#[cfg(target_os = "solana")]
	{
		use core::any::TypeId;
		use keetanetwork_contract_std::abi::zk::{EXT, MAX_N, op};
		if val != TypeId::of::<Val>() || challenge != TypeId::of::<Challenge>() || n > MAX_N {
			return false;
		}
		const _: () = assert!(core::mem::size_of::<Challenge>() == 4 * EXT);
		// SAFETY: `Val` and `Challenge` are `repr(transparent)` over their Montgomery `u32` words (one and
		// five), as the `TypeId`s confirm.
		let (coeffs, values, out) = unsafe {
			(
				core::slice::from_raw_parts(coeffs.cast::<u32>(), n * EXT),
				core::slice::from_raw_parts(values.cast::<u32>(), n),
				core::slice::from_raw_parts_mut(out.cast::<u32>(), EXT),
			)
		};
		keetanetwork_contract_std::zk::koalabear(op::EXT_DOT_BASE, out, coeffs, values, n);
		for word in out.iter_mut() {
			*word = (u64::from(*word) * MONTGOMERY_INVERSE % u64::from(P)) as u32;
		}
		true
	}
	#[cfg(not(target_os = "solana"))]
	{
		let _ = (val, challenge, coeffs, values, n, out, MONTGOMERY_INVERSE);
		false
	}
}

#[cfg(feature = "contract")]
mod known;

#[cfg(feature = "contract")]
mod ops;

#[cfg(feature = "contract")]
mod decode;
