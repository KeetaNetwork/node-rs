//! SHAKE256 key derivation of SPEC c and d.

use alloc::vec;
use alloc::vec::Vec;

use crate::KDF_ID;
use crate::encode::lp;

pub fn shake256(m: &[u8], out: &mut [u8]) {
	libcrux_sha3::shake256_ema(out, m);
}

/// `network_id u64 BE || account u32 BE`.
pub fn context(network_id: u64, account: u32) -> [u8; 12] {
	let mut c = [0u8; 12];
	c[..8].copy_from_slice(&network_id.to_be_bytes());
	c[8..].copy_from_slice(&account.to_be_bytes());
	c
}

/// `KDF(label, L) = SHAKE256(S || "KEETA-SHIELDED-v1" || lp(label) || u16 BE L || ctx)`.
pub fn kdf(seed: &[u8; 32], label: &str, len: u16, network_id: u64, account: u32) -> Vec<u8> {
	let mut m = Vec::with_capacity(32 + KDF_ID.len() + 2 + label.len() + 2 + 12);
	m.extend_from_slice(seed);
	m.extend_from_slice(KDF_ID);
	lp(label.as_bytes(), &mut m);
	m.extend_from_slice(&len.to_be_bytes());
	m.extend_from_slice(&context(network_id, account));
	let mut out = vec![0u8; usize::from(len)];
	shake256(&m, &mut out);
	m.fill(0);
	out
}

/// `SHAKE256("KEETA-SHIELDED-v1" || lp(label) || rseed, 64)`.
pub fn note_derive(label: &str, rseed: &[u8; 32]) -> [u8; 64] {
	let mut m = Vec::with_capacity(KDF_ID.len() + 2 + label.len() + 32);
	m.extend_from_slice(KDF_ID);
	lp(label.as_bytes(), &mut m);
	m.extend_from_slice(rseed);
	let mut out = [0u8; 64];
	shake256(&m, &mut out);
	out
}
