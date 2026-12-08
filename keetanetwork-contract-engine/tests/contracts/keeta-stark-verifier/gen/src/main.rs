//! Proves the stand-in AIR at the pool's configuration with fixed seeds, and
//! writes each proof as the verifier's instruction data.

extern crate alloc;

#[path = "../../src/air.rs"]
mod air;

use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_koala_bear::{
	GenericPoseidon2LinearLayersKoalaBear, KoalaBear, KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS,
	KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_16, KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
	KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_16_INTERNAL,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_merkle_tree::MerkleTreeHidingMmcs;
#[allow(deprecated)]
use p3_poseidon2_air::RoundConstants;
use p3_sha256::Sha256;
use p3_symmetric::{CompressionFunctionFromHasher, CryptographicHasher, SerializingHasher};
use p3_uni_stark::{prove, verify, StarkConfig};
use rand::rngs::StdRng;
use rand::SeedableRng;

type Val = KoalaBear;
type Challenge = QuinticTrinomialExtensionField<Val>;
type ValMmcs = MerkleTreeHidingMmcs<
	Val,
	u8,
	SerializingHasher<Sha256>,
	CompressionFunctionFromHasher<Sha256, 2, 32>,
	StdRng,
	2,
	32,
	5,
>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type Pcs = HidingFriPcs<Val, Radix2DitParallel<Val>, ValMmcs, ChallengeMmcs, StdRng>;
type Challenger = SerializingChallenger32<Val, HashChallenger<u8, Sha256, 32>>;
type Config = StarkConfig<Pcs, Challenge, Challenger>;

// Must match the contract's (src/lib.rs).
const DESCRIPTOR: &str = include_str!("../../descriptor.txt");

fn config(seed: u64) -> Config {
	let mmcs = ValMmcs::new(
		SerializingHasher::new(Sha256),
		CompressionFunctionFromHasher::new(Sha256),
		0,
		StdRng::seed_from_u64(2 * seed + 1),
	);
	let fri = FriParameters {
		log_blowup: 10,
		log_final_poly_len: 6,
		max_log_arity: 3,
		num_queries: 13,
		batch_proof_of_work_bits: 0,
		commit_proof_of_work_bits: 0,
		query_proof_of_work_bits: 0,
		mmcs: ChallengeMmcs::new(mmcs.clone()),
	};
	let dimension = <Challenge as BasedVectorSpace<Val>>::DIMENSION;
	let pcs =
		Pcs::new::<Challenge>(Radix2DitParallel::default(), mmcs, fri, dimension, StdRng::seed_from_u64(2 * seed));
	let config_hash = Sha256.hash_slice(DESCRIPTOR.as_bytes());
	Config::new(pcs, Challenger::from_hasher(config_hash.to_vec(), Sha256))
}

/// The trace for these permutation inputs, one per row.
#[allow(deprecated)]
fn trace(inputs: Vec<[KoalaBear; 16]>) -> RowMajorMatrix<KoalaBear> {
	let constants = RoundConstants::new(
		KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL,
		KOALABEAR_POSEIDON2_RC_16_INTERNAL,
		KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
	);
	let permutations = p3_poseidon2_air::generate_trace_rows::<
		KoalaBear,
		GenericPoseidon2LinearLayersKoalaBear,
		16,
		3,
		0,
		KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS,
		KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_16,
	>(inputs, &constants, 0);
	let mut values = Vec::with_capacity(permutations.height() * air::WIDTH);
	for row in permutations.row_slices() {
		values.extend_from_slice(row);
		let mut x = row[air::P2_COLUMNS - 1];
		for k in air::P2_COLUMNS - 1..air::WIDTH - 1 {
			x = x.cube() + KoalaBear::from_usize(k);
			values.push(x);
		}
	}
	RowMajorMatrix::new(values, air::WIDTH)
}

fn main() {
	let seeds: Vec<u64> = std::env::args()
		.skip(1)
		.map(|seed| seed.parse().expect("a seed"))
		.collect();
	let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../proofs");
	for seed in seeds {
		let rows = 1 << air::LOG_ROWS;
		let inputs: Vec<[Val; 16]> = (0..rows)
			.map(|row| {
				core::array::from_fn(|i| {
					let x = (seed * 1_000_003 + (row * 16 + i) as u64).wrapping_mul(2_654_435_761);
					Val::from_u64(x % u64::from(Val::ORDER_U32))
				})
			})
			.collect();
		let trace = trace(inputs);
		let public: Vec<Val> = trace.values[..air::PUBLIC_VALUES].to_vec();
		let config = config(seed);
		let proof = prove(&config, &air::StandInAir, trace, &public).expect("prove");
		verify(&config, &air::StandInAir, &proof, &public).expect("verify natively");
		let bytes = postcard::to_allocvec(&proof).expect("encode");
		let mut data: Vec<u8> = public
			.iter()
			.flat_map(|value| value.as_canonical_u32().to_le_bytes())
			.collect();
		data.extend_from_slice(&bytes);
		std::fs::write(out.join(format!("standin-{seed}.bin")), &data).expect("write");
		println!("seed {seed}: proof {} bytes, instruction data {} bytes", bytes.len(), data.len());
	}
}
