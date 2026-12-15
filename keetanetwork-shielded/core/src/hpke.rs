//! Single-shot HPKE base mode, KEM 0x0041 ML-KEM-768, KDF 0x0001 HKDF-SHA256, AEAD 0x0003 ChaCha20-Poly1305
//! (draft-ietf-hpke-pq-05, RFC 9180 key schedule), for note ciphertexts (SPEC d).

use alloc::vec::Vec;

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use hkdf::Hkdf;
use libcrux_ml_kem::mlkem768::{self, MlKem768Ciphertext, MlKem768KeyPair, MlKem768PublicKey};
use sha2::Sha256;

use crate::abi::{CT_LEN, ENC_LEN};
use crate::encode::lp;
use crate::kdf::shake256;
use crate::note::PLAINTEXT_LEN;

pub const KEM_ID: u16 = 0x0041;
pub const KDF_ID: u16 = 0x0001;
pub const AEAD_ID: u16 = 0x0003;
pub const EK_LEN: usize = 1184;
pub const INFO_LABEL: &[u8] = b"keeta-shielded-note-v1/draft-ietf-hpke-pq-05";
const TAG_LEN: usize = 16;

fn kem_suite() -> [u8; 5] {
	let k = KEM_ID.to_be_bytes();
	[b'K', b'E', b'M', k[0], k[1]]
}

fn hpke_suite() -> [u8; 10] {
	let (k, f, a) = (KEM_ID.to_be_bytes(), KDF_ID.to_be_bytes(), AEAD_ID.to_be_bytes());
	[b'H', b'P', b'K', b'E', k[0], k[1], f[0], f[1], a[0], a[1]]
}

/// SHAKE256.LabeledDerive(ikm, label, ctx, L) with suite "KEM" || 0x0041.
fn labeled_derive(ikm: &[u8], label: &[u8], ctx: &[u8], out: &mut [u8]) {
	let mut m = Vec::with_capacity(ikm.len() + 7 + 5 + 2 + label.len() + 2 + ctx.len());
	m.extend_from_slice(ikm);
	m.extend_from_slice(b"HPKE-v1");
	m.extend_from_slice(&kem_suite());
	lp(label, &mut m);
	m.extend_from_slice(&(out.len() as u16).to_be_bytes());
	m.extend_from_slice(ctx);
	shake256(&m, out);
	m.fill(0);
}

/// DeriveKeyPair(ikm): the 64-byte seed d || z and the encapsulation key.
pub fn derive_key_pair(ikm: &[u8]) -> ([u8; 64], [u8; EK_LEN]) {
	let mut seed = [0u8; 64];
	labeled_derive(ikm, b"DeriveKeyPair", b"", &mut seed);
	let kp = mlkem768::generate_key_pair(seed);
	let mut ek = [0u8; EK_LEN];
	ek.copy_from_slice(kp.public_key().as_slice());
	(seed, ek)
}

pub fn validate_ek(ek: &[u8; EK_LEN]) -> bool {
	mlkem768::validate_public_key(&MlKem768PublicKey::from(*ek))
}

fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
	let mut li = Vec::with_capacity(7 + suite.len() + label.len() + ikm.len());
	li.extend_from_slice(b"HPKE-v1");
	li.extend_from_slice(suite);
	li.extend_from_slice(label);
	li.extend_from_slice(ikm);
	let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &li);
	li.fill(0);
	prk.into()
}

fn labeled_expand(suite: &[u8], prk: &[u8; 32], label: &[u8], info: &[u8], out: &mut [u8]) {
	let mut li = Vec::with_capacity(2 + 7 + suite.len() + label.len() + info.len());
	li.extend_from_slice(&(out.len() as u16).to_be_bytes());
	li.extend_from_slice(b"HPKE-v1");
	li.extend_from_slice(suite);
	li.extend_from_slice(label);
	li.extend_from_slice(info);
	let hk = Hkdf::<Sha256>::from_prk(prk).expect("32-byte prk");
	hk.expand(&li, out).expect("short output");
}

/// Key and base nonce of the base-mode key schedule (default psk and psk_id) for `suite`.
fn key_schedule_for(suite: &[u8], shared_secret: &[u8], info: &[u8], key: &mut [u8], nonce: &mut [u8; 12]) {
	let psk_id_hash = labeled_extract(suite, b"", b"psk_id_hash", b"");
	let info_hash = labeled_extract(suite, b"", b"info_hash", info);
	let mut ksc = [0u8; 65];
	ksc[1..33].copy_from_slice(&psk_id_hash);
	ksc[33..].copy_from_slice(&info_hash);
	let mut secret = labeled_extract(suite, shared_secret, b"secret", b"");
	labeled_expand(suite, &secret, b"key", &ksc, key);
	labeled_expand(suite, &secret, b"base_nonce", &ksc, nonce);
	secret.fill(0);
}

fn key_schedule(shared_secret: &[u8], info: &[u8]) -> ([u8; 32], [u8; 12]) {
	let mut key = [0u8; 32];
	let mut nonce = [0u8; 12];
	key_schedule_for(&hpke_suite(), shared_secret, info, &mut key, &mut nonce);
	(key, nonce)
}

/// `lp(INFO_LABEL) || network_id u64 BE || pool_id`.
pub fn info(network_id: u64, pool_id: &[u8; 32]) -> Vec<u8> {
	let mut v = Vec::with_capacity(2 + INFO_LABEL.len() + 8 + 32);
	lp(INFO_LABEL, &mut v);
	v.extend_from_slice(&network_id.to_be_bytes());
	v.extend_from_slice(pool_id);
	v
}

/// `enc || ChaCha20-Poly1305(pt, aad = cm)`. `ikm_e` must be 32 fresh random bytes. None for an invalid ek.
pub fn seal(
	ek: &[u8; EK_LEN],
	ikm_e: [u8; 32],
	info: &[u8],
	cm: &[u8; 32],
	pt: &[u8; PLAINTEXT_LEN],
) -> Option<[u8; CT_LEN]> {
	let pk = MlKem768PublicKey::from(*ek);
	if !mlkem768::validate_public_key(&pk) {
		return None;
	}
	let (enc, ss) = mlkem768::encapsulate(&pk, ikm_e);
	let (mut key, nonce) = key_schedule(ss.as_slice(), info);
	let aead = ChaCha20Poly1305::new_from_slice(&key).ok()?;
	key.fill(0);
	let mut out = [0u8; CT_LEN];
	out[..ENC_LEN].copy_from_slice(enc.as_slice());
	let body = &mut out[ENC_LEN..ENC_LEN + PLAINTEXT_LEN];
	body.copy_from_slice(pt);
	let tag = aead
		.encrypt_in_place_detached(Nonce::from_slice(&nonce), cm, body)
		.ok()?;
	out[ENC_LEN + PLAINTEXT_LEN..].copy_from_slice(&tag);
	Some(out)
}

/// A receiver's expanded decapsulation key, built once per scan.
pub struct Opener {
	kp: MlKem768KeyPair,
}

impl Opener {
	pub fn new(dk_seed: &[u8; 64]) -> Self {
		Self { kp: mlkem768::generate_key_pair(*dk_seed) }
	}

	pub fn open(&self, info: &[u8], cm: &[u8; 32], ct: &[u8; CT_LEN]) -> Option<[u8; PLAINTEXT_LEN]> {
		let enc: [u8; ENC_LEN] = ct[..ENC_LEN].try_into().ok()?;
		let ss = mlkem768::decapsulate(self.kp.private_key(), &MlKem768Ciphertext::from(enc));
		let (mut key, nonce) = key_schedule(ss.as_slice(), info);
		let aead = ChaCha20Poly1305::new_from_slice(&key).ok()?;
		key.fill(0);
		let mut pt = [0u8; PLAINTEXT_LEN];
		pt.copy_from_slice(&ct[ENC_LEN..ENC_LEN + PLAINTEXT_LEN]);
		let tag = Tag::from_slice(&ct[ENC_LEN + PLAINTEXT_LEN..ENC_LEN + PLAINTEXT_LEN + TAG_LEN]);
		match aead.decrypt_in_place_detached(Nonce::from_slice(&nonce), cm, &mut pt, tag) {
			Ok(()) => Some(pt),
			Err(_) => {
				pt.fill(0);
				None
			}
		}
	}
}

pub fn open(dk_seed: &[u8; 64], info: &[u8], cm: &[u8; 32], ct: &[u8; CT_LEN]) -> Option<[u8; PLAINTEXT_LEN]> {
	Opener::new(dk_seed).open(info, cm, ct)
}

#[cfg(test)]
mod tests {
	use super::*;
	use alloc::vec::Vec;

	fn h(v: &serde_json::Value) -> Vec<u8> {
		crate::text::unhex(v.as_str().unwrap()).unwrap()
	}

	#[test]
	fn matches_the_hpke_pq_05_mlkem768_vector() {
		let all: serde_json::Value =
			serde_json::from_str(include_str!("../../vectors/external/hpke-pq05-mlkem768.json")).unwrap();
		let mut n = 0;
		for v in all["vectors"].as_array().unwrap() {
			let (seed, ek) = derive_key_pair(&h(&v["ikmR"]));
			assert_eq!(seed.as_slice(), h(&v["skRm"]));
			assert_eq!(ek.as_slice(), h(&v["pkRm"]));
			let ikm_e: [u8; 32] = h(&v["ikmE"]).try_into().unwrap();
			let (enc, ss) = mlkem768::encapsulate(&MlKem768PublicKey::from(ek), ikm_e);
			assert_eq!(enc.as_slice().to_vec(), h(&v["enc"]));
			assert_eq!(ss.as_slice().to_vec(), h(&v["shared_secret"]));
			let suite = h(&v["suite_id"]);
			assert_eq!(&suite[..6], b"HPKE\x00\x41");
			let mut key = alloc::vec![0u8; h(&v["key"]).len()];
			let mut nonce = [0u8; 12];
			key_schedule_for(&suite, ss.as_slice(), &h(&v["info"]), &mut key, &mut nonce);
			assert_eq!(key, h(&v["key"]));
			assert_eq!(nonce.as_slice(), h(&v["base_nonce"]));
			n += 1;
		}
		assert!(n > 0);
	}

	#[test]
	fn seal_opens_only_with_the_right_key_info_and_aad() {
		let (seed, ek) = derive_key_pair(&[7u8; 64]);
		let (other, _) = derive_key_pair(&[8u8; 64]);
		let info = info(0x5445_5354, &[1; 32]);
		let pt = [5u8; PLAINTEXT_LEN];
		let ct = seal(&ek, [9; 32], &info, &[2; 32], &pt).unwrap();
		assert_eq!(open(&seed, &info, &[2; 32], &ct), Some(pt));
		assert_eq!(open(&other, &info, &[2; 32], &ct), None);
		assert_eq!(open(&seed, &info, &[3; 32], &ct), None);
		assert_eq!(open(&seed, &super::info(0x5382, &[1; 32]), &[2; 32], &ct), None);
		for at in [0, ENC_LEN, CT_LEN - 1] {
			let mut bad = ct;
			bad[at] ^= 1;
			assert_eq!(open(&seed, &info, &[2; 32], &bad), None, "flipped byte {at}");
		}
		let mut bad_ek = ek;
		bad_ek[0..2].copy_from_slice(&[0xff, 0xff]);
		assert!(seal(&bad_ek, [9; 32], &info, &[2; 32], &pt).is_none());
	}
}
