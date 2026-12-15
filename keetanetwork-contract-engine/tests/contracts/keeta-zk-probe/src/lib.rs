//! A contract for testing the engine's zero-knowledge host functions rather
//! than for use. It calls one with raw arguments, some of them made into
//! pointers into a buffer it copies from the instruction, and returns the
//! buffer afterwards: so tests can pass anything, bad pointers included.
//!
//! Instruction: the function (an index into [`FUNCTIONS`]), a byte whose bit
//! `i` makes argument `i` an offset into the buffer, a byte whose bit `i`
//! makes it an offset into read-only memory, the five arguments (`u64` LE),
//! then the buffer.

#![allow(unsafe_code)]

use keetanetwork_contract_std::abi::syscall;
#[cfg(target_os = "solana")]
use keetanetwork_contract_std::abi::syscall_hash;
use keetanetwork_contract_std::{bail, entrypoint, set_return_data, Context, ContractResult};

entrypoint!(process);

/// The host functions, by the index the instruction names them with.
pub const FUNCTIONS: [&str; 5] = [
	syscall::POSEIDON2_PERMUTE,
	syscall::POSEIDON2_COMPRESS,
	syscall::POSEIDON2_HASH,
	syscall::POSEIDON2_MERKLE,
	syscall::KOALABEAR,
];

/// Bytes before the buffer.
pub const HEADER: usize = 3 + 5 * 8;

/// Memory the contract cannot write, for outputs that must be refused.
static READ_ONLY: [u32; 64] = [0; 64];

/// An instruction calling `function` with `args`, `relative` and
/// `read_only` the bit masks of arguments that are offsets.
pub fn instruction(function: u8, relative: u8, read_only: u8, args: [u64; 5], buffer: &[u32]) -> Vec<u8> {
	let mut data = vec![function, relative, read_only];
	for arg in args {
		data.extend_from_slice(&arg.to_le_bytes());
	}
	for word in buffer {
		data.extend_from_slice(&word.to_le_bytes());
	}
	data
}

#[cfg(target_os = "solana")]
macro_rules! host {
	($name:expr, $args:expr) => {{
		const KEY: usize = syscall_hash($name.as_bytes()) as usize;
		// SAFETY: sBPF v3 resolves a call to this constant as the host
		// function registered under the name, which checks every pointer.
		let function: extern "C" fn(u64, u64, u64, u64, u64) -> u64 = unsafe { core::mem::transmute(KEY) };
		let [a, b, c, d, e] = $args;
		function(a, b, c, d, e)
	}};
}

fn process(ctx: &mut Context) -> ContractResult {
	let data = ctx.data;
	if data.len() < HEADER || !(data.len() - HEADER).is_multiple_of(4) {
		bail!("bad instruction");
	}
	let (function, relative, read_only) = (data[0], data[1], data[2]);
	let mut buffer: Vec<u32> = data[HEADER..]
		.chunks_exact(4)
		.map(|word| u32::from_le_bytes([word[0], word[1], word[2], word[3]]))
		.collect();
	let base = buffer.as_mut_ptr() as u64;
	let mut args = [0u64; 5];
	for (i, arg) in args.iter_mut().enumerate() {
		let at = 3 + 8 * i;
		let mut raw = [0u8; 8];
		raw.copy_from_slice(&data[at..at + 8]);
		let raw = u64::from_le_bytes(raw);
		*arg = if relative >> i & 1 == 1 {
			base + raw
		} else if read_only >> i & 1 == 1 {
			READ_ONLY.as_ptr() as u64 + raw
		} else {
			raw
		};
	}
	call(function, args)?;
	let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_le_bytes()).collect();
	set_return_data(&bytes);
	Ok(())
}

#[cfg(target_os = "solana")]
fn call(function: u8, args: [u64; 5]) -> ContractResult {
	match function {
		0 => host!(syscall::POSEIDON2_PERMUTE, args),
		1 => host!(syscall::POSEIDON2_COMPRESS, args),
		2 => host!(syscall::POSEIDON2_HASH, args),
		3 => host!(syscall::POSEIDON2_MERKLE, args),
		4 => host!(syscall::KOALABEAR, args),
		_ => bail!("unknown function"),
	};
	Ok(())
}

#[cfg(not(target_os = "solana"))]
fn call(_function: u8, _args: [u64; 5]) -> ContractResult {
	bail!("only in the engine")
}
