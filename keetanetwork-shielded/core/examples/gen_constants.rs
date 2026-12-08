//! Prints abi/zero.rs and the CONFIG_HASH literal (run after changing Poseidon2 or the descriptor).
use keetanetwork_shielded_core::{config, poseidon2::compress};
use sha2::{Digest, Sha256};

fn main() {
	let mut z = [0u32; 8];
	println!(
		"use crate::Digest;\n\n/// zero[0] = 8 zero elements, zero[k + 1] = C(zero[k], zero[k]); zero[32] is the empty root."
	);
	println!("pub const ZERO: [Digest; 33] = [");
	for _ in 0..33 {
		println!("\t{z:?},");
		z = compress(&z, &z);
	}
	println!("];");
	let h = Sha256::digest(config::DESCRIPTOR.as_bytes());
	println!("CONFIG_HASH {}", hex::encode(h));
}
