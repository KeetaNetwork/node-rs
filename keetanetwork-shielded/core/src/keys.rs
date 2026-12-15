//! Shielded keys from the 32-byte KeetaNet seed, bound to (network, account) (SPEC c).

use crate::Digest;
use crate::encode::wide;
use crate::hpke::{EK_LEN, derive_key_pair};
use crate::kdf::kdf;
use crate::note::owner_tag;

pub const NETWORK_TEST: u64 = 0x5445_5354;
pub const NETWORK_MAIN: u64 = 0x5382;

pub const LABEL_SPEND: &str = "spend-auth";
pub const LABEL_NULLIFIER: &str = "nullifier";
pub const LABEL_NOTE_KEM: &str = "note-kem/mlkem768";
pub const LABEL_STORE: &str = "wallet-note-store";

/// Secret: never logged or stored. Cleared on drop.
pub struct ShieldedKeys {
	pub ask: Digest,
	pub nk: Digest,
	pub owner_tag: Digest,
	pub dk_seed: [u8; 64],
	pub ek: [u8; EK_LEN],
}

impl Drop for ShieldedKeys {
	fn drop(&mut self) {
		self.ask.fill(0);
		self.nk.fill(0);
		self.dk_seed.fill(0);
		core::hint::black_box(&self.ask);
		core::hint::black_box(&self.nk);
		core::hint::black_box(&self.dk_seed);
	}
}

fn wide_kdf(seed: &[u8; 32], label: &str, network_id: u64, account: u32) -> Digest {
	let mut b = kdf(seed, label, 64, network_id, account);
	let arr: [u8; 64] = b.as_slice().try_into().expect("64 bytes");
	b.fill(0);
	wide(&arr)
}

/// KDF("note-kem/mlkem768", 64), the input of DeriveKeyPair.
pub fn ikm_kem(seed: &[u8; 32], network_id: u64, account: u32) -> [u8; 64] {
	let mut b = kdf(seed, LABEL_NOTE_KEM, 64, network_id, account);
	let arr: [u8; 64] = b.as_slice().try_into().expect("64 bytes");
	b.fill(0);
	arr
}

pub fn derive(seed: &[u8; 32], network_id: u64, account: u32) -> ShieldedKeys {
	let ask = wide_kdf(seed, LABEL_SPEND, network_id, account);
	let nk = wide_kdf(seed, LABEL_NULLIFIER, network_id, account);
	let mut ikm = ikm_kem(seed, network_id, account);
	let (dk_seed, ek) = derive_key_pair(&ikm);
	ikm.fill(0);
	ShieldedKeys { owner_tag: owner_tag(&ask, &nk), ask, nk, dk_seed, ek }
}

/// AES-256-GCM key of the wallet's note store.
pub fn store_key(seed: &[u8; 32], network_id: u64, account: u32) -> [u8; 32] {
	let mut b = kdf(seed, LABEL_STORE, 32, network_id, account);
	let arr: [u8; 32] = b.as_slice().try_into().expect("32 bytes");
	b.fill(0);
	arr
}

#[cfg(test)]
mod tests {
	use super::*;
	use sha2::{Digest as _, Sha256};

	fn h(v: &serde_json::Value) -> alloc::vec::Vec<u8> {
		crate::text::unhex(v.as_str().unwrap()).unwrap()
	}

	#[test]
	fn derive_key_pair_matches_phase1b() {
		let all: serde_json::Value =
			serde_json::from_str(include_str!("../../vectors/external/phase1b-derive-key-pair.json")).unwrap();
		for v in all["vectors"].as_array().unwrap() {
			let (seed, ek) = derive_key_pair(&h(&v["ikm_kem"]));
			assert_eq!(seed[..32], h(&v["d"])[..]);
			assert_eq!(seed[32..], h(&v["z"])[..]);
			assert_eq!(Sha256::digest(ek).as_slice(), h(&v["ek_sha256"]));
		}
	}

	#[test]
	fn keys_bind_network_and_account() {
		let a = derive(&[1; 32], NETWORK_TEST, 0);
		let b = derive(&[1; 32], NETWORK_MAIN, 0);
		let c = derive(&[1; 32], NETWORK_TEST, 1);
		assert_ne!(a.owner_tag, b.owner_tag);
		assert_ne!(a.owner_tag, c.owner_tag);
		assert_ne!(a.ek, b.ek);
		assert_eq!(a.owner_tag, crate::note::owner_tag(&a.ask, &a.nk));
		assert_ne!(store_key(&[1; 32], NETWORK_TEST, 0), store_key(&[1; 32], NETWORK_MAIN, 0));
	}
}
