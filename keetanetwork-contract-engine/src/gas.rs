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
