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

/// One Poseidon2 permutation (width 16) in a `keeta_poseidon2_*` call.
pub const POSEIDON2_PERM: u64 = 800;

/// Per element of `keeta_koalabear`'s extension addition and subtraction.
pub const KOALABEAR_EXT_ADD: u64 = 4;

/// Per extension product (`EXT_MUL`, and each term of `EXT_DOT`).
pub const KOALABEAR_EXT_MUL: u64 = 48;

/// Per product of an extension and a base element (`EXT_MUL_BASE`).
pub const KOALABEAR_EXT_MUL_BASE: u64 = 12;

/// Per term of `EXT_DOT_BASE`.
pub const KOALABEAR_EXT_DOT_BASE: u64 = 8;

/// Once per batch inversion (`EXT_INV`, `BASE_INV`): the one real inversion.
pub const KOALABEAR_INV: u64 = 120;

/// Per element of an extension batch inversion.
pub const KOALABEAR_EXT_INV: u64 = 56;

/// Per element of a base batch inversion.
pub const KOALABEAR_BASE_INV: u64 = 20;

/// Per row of `FRI_FOLD`, charged as arity 8: the arities are in memory,
/// and gas is due before memory is read.
pub const KOALABEAR_FRI_FOLD: u64 = 460;

/// Gas for `count` Poseidon2 permutations.
pub fn poseidon2(count: usize) -> u64 {
	SYSCALL + POSEIDON2_PERM * count as u64
}

/// Gas for `keeta_koalabear`'s `op` over `n`, from the arguments alone.
pub fn koalabear(op: u64, n: usize) -> u64 {
	use keetanetwork_contract_std::abi::zk::op;
	let n = n as u64;
	SYSCALL
		+ match op {
			op::EXT_ADD | op::EXT_SUB => KOALABEAR_EXT_ADD * n,
			op::EXT_MUL | op::EXT_DOT => KOALABEAR_EXT_MUL * n,
			op::EXT_MUL_BASE => KOALABEAR_EXT_MUL_BASE * n,
			op::EXT_INV => KOALABEAR_INV + KOALABEAR_EXT_INV * n,
			op::EXT_DOT_BASE => KOALABEAR_EXT_DOT_BASE * n,
			op::BASE_INV => KOALABEAR_INV + KOALABEAR_BASE_INV * n,
			op::FRI_FOLD => KOALABEAR_FRI_FOLD * n,
			_ => 0,
		}
}
