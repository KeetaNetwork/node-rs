//! Gas, in compute units.
//!
//! As on Solana, every sBPF instruction costs one unit, and host functions
//! charge for their work on top. The numbers follow Solana's schedule where
//! there is an equivalent (host function base cost, invocation, hashing,
//! memory operations); storage and ledger operations, which Solana prices
//! through rent and fees instead, are provisional.

/// Every host function call.
pub const SYSCALL: u64 = 100;

/// Bytes copied, compared or set per unit (memory host functions, return
/// data, instruction data).
pub const BYTES_PER_UNIT: u64 = 250;

/// Running a contract: each top-level call and each invocation.
pub const INVOKE: u64 = 1_000;

/// SHA-256, plus one unit per two bytes hashed.
pub const SHA256: u64 = 85;

/// Loading an account into an invocation, plus one unit per 32 bytes.
pub const ACCOUNT_LOAD: u64 = 100;

/// Writing a changed account, plus one unit per 8 bytes.
pub const ACCOUNT_WRITE: u64 = 1_000;

/// A ledger effect: `SEND`, `SET_INFO`, or creating, minting or burning a
/// token.
pub const LEDGER: u64 = 1_000;

/// Checking a signature, plus one unit per two bytes of message hashed.
/// Solana's `secp256k1_recover` costs the same: a curve operation takes
/// about as long as 25,000 interpreted instructions.
pub const VERIFY: u64 = 25_000;

/// Event attributes go into every vote on the call, as written state does,
/// so their bytes cost the same: one unit per 8 bytes.
pub const EVENT_BYTES_PER_UNIT: u64 = 8;

/// Gas for handling `bytes` bytes of memory.
pub fn bytes(bytes: usize) -> u64 {
	bytes as u64 / BYTES_PER_UNIT
}

/// Gas for hashing `bytes` bytes.
pub fn sha256(bytes: usize) -> u64 {
	SHA256 + bytes as u64 / 2
}

/// Gas for checking a signature of a `bytes`-byte message.
pub fn verify(bytes: usize) -> u64 {
	VERIFY + bytes as u64 / 2
}

/// Gas for `bytes` bytes of event attributes.
pub fn event(bytes: usize) -> u64 {
	bytes as u64 / EVENT_BYTES_PER_UNIT
}

/// Gas for loading an account of `bytes` bytes.
pub fn account_load(bytes: usize) -> u64 {
	ACCOUNT_LOAD + bytes as u64 / 32
}

/// Gas for writing an account of `bytes` bytes.
pub fn account_write(bytes: usize) -> u64 {
	ACCOUNT_WRITE + bytes as u64 / 8
}

// The zero-knowledge host functions: gas = ceil(1.25 x ns) per unit (SPEC h), the
// greatest of three runs of `zk::tests::gas_benchmark` (Apple M4 Max, scalar). The
// fixed parts are what a one-unit call takes beyond its unit, less `SYSCALL`. Same
// machine: SHA-256 0.34 ns per byte (charged 0.5), ed25519 `verify` 19.3 us
// (charged 25,000), so about 1.3 to 1.5 gas per ns.

/// One Poseidon2 permutation (width 16) in a `keeta_poseidon2_*` call: 505 ns.
pub const POSEIDON2_PERM: u64 = 631;

/// Each `keeta_poseidon2_*` call: 149 ns beyond its permutations.
pub const POSEIDON2_CALL: u64 = 87;

/// Per element of `keeta_koalabear`'s extension addition and subtraction: 6.4 ns.
pub const KOALABEAR_EXT_ADD: u64 = 8;

/// Per extension product (`EXT_MUL`): 9.1 ns.
pub const KOALABEAR_EXT_MUL: u64 = 12;

/// Per product of an extension and a base element (`EXT_MUL_BASE`): 5.0 ns.
pub const KOALABEAR_EXT_MUL_BASE: u64 = 7;

/// Per term of `EXT_DOT_BASE`: 4.6 ns.
pub const KOALABEAR_EXT_DOT_BASE: u64 = 6;

/// Per term of `EXT_DOT`: 7.4 ns.
pub const KOALABEAR_EXT_DOT: u64 = 10;

/// Once per batch inversion (`EXT_INV`, `BASE_INV`), the one real inversion: 150 ns.
pub const KOALABEAR_INV: u64 = 88;

/// Per element of an extension batch inversion: 17.3 ns.
pub const KOALABEAR_EXT_INV: u64 = 22;

/// Per element of a base batch inversion: 3.1 ns.
pub const KOALABEAR_BASE_INV: u64 = 4;

/// Per row of `FRI_FOLD`, charged as arity 8 (the arities are in memory, and
/// gas is due before memory is read): 306 ns.
pub const KOALABEAR_FRI_FOLD: u64 = 383;

/// Each `FRI_FOLD` call: 96 ns beyond its rows.
pub const KOALABEAR_FRI_FOLD_CALL: u64 = 21;

/// Gas for a `keeta_poseidon2_*` call of `count` permutations.
pub fn poseidon2(count: usize) -> u64 {
	SYSCALL + POSEIDON2_CALL + POSEIDON2_PERM * count as u64
}

/// Gas for `keeta_koalabear`'s `op` over `n`, from the arguments alone.
pub fn koalabear(op: u64, n: usize) -> u64 {
	use keetanetwork_contract_std::abi::zk::op;
	let n = n as u64;
	SYSCALL
		+ match op {
			op::EXT_ADD | op::EXT_SUB => KOALABEAR_EXT_ADD * n,
			op::EXT_MUL => KOALABEAR_EXT_MUL * n,
			op::EXT_DOT => KOALABEAR_EXT_DOT * n,
			op::EXT_MUL_BASE => KOALABEAR_EXT_MUL_BASE * n,
			op::EXT_INV => KOALABEAR_INV + KOALABEAR_EXT_INV * n,
			op::EXT_DOT_BASE => KOALABEAR_EXT_DOT_BASE * n,
			op::BASE_INV => KOALABEAR_INV + KOALABEAR_BASE_INV * n,
			op::FRI_FOLD => KOALABEAR_FRI_FOLD_CALL + KOALABEAR_FRI_FOLD * n,
			_ => 0,
		}
}
