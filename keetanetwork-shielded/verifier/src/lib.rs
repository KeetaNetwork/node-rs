//! Verifies `keeta-spend-v1` proofs at the pool's configuration (SPEC a). Every parameter is a constant here; a
//! proof only carries `degree_bits`, which must match. On sBPF, SHA-256 runs through `keeta_sha256`.

#![no_std]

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
use p3_symmetric::{CompressionFunctionFromHasher, CryptographicHasher, SerializingHasher};
use p3_uni_stark::{Proof, StarkConfig};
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

pub type FieldHash = SerializingHasher<Sha256>;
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
	let mmcs = ValMmcs::new(FieldHash::new(Sha256), Compress::new(Sha256), CAP_HEIGHT, StdRng::from_seed(mmcs_seed));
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
	let proof: Proof<Config> = match postcard::take_from_bytes(proof) {
		Ok((proof, [])) => proof,
		_ => return Err(VerifyError::BadProofEncoding),
	};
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
