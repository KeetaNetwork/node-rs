//! Shielded address v1: `0x01 || network_id u64 BE || owner_tag 32 || ek 1184 || checksum 4`, text "ks1" ||
//! base64url without padding (SPEC c).

use alloc::string::String;

use sha2::{Digest as _, Sha256};

use crate::Digest;
use crate::encode::{digest_from_slice, digest_to_bytes};
use crate::hpke::{EK_LEN, validate_ek};
use crate::text::{base64url, unbase64url};

pub const VERSION: u8 = 1;
pub const LEN: usize = 1 + 8 + 32 + EK_LEN + 4;
pub const PREFIX: &str = "ks1";
pub const TEXT_LEN: usize = 1642;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressError {
	Prefix,
	Encoding,
	Length,
	Version,
	Checksum,
	Network,
	OwnerTag,
	PublicKey,
}

pub fn to_bytes(network_id: u64, owner_tag: &Digest, ek: &[u8; EK_LEN]) -> [u8; LEN] {
	let mut b = [0u8; LEN];
	b[0] = VERSION;
	b[1..9].copy_from_slice(&network_id.to_be_bytes());
	b[9..41].copy_from_slice(&digest_to_bytes(owner_tag));
	b[41..41 + EK_LEN].copy_from_slice(ek);
	let h = Sha256::digest(&b[..LEN - 4]);
	b[LEN - 4..].copy_from_slice(&h[..4]);
	b
}

pub fn encode(network_id: u64, owner_tag: &Digest, ek: &[u8; EK_LEN]) -> String {
	let mut s = String::with_capacity(TEXT_LEN);
	s.push_str(PREFIX);
	s.push_str(&base64url(&to_bytes(network_id, owner_tag, ek)));
	s
}

pub fn from_bytes(b: &[u8]) -> Result<(u64, Digest, [u8; EK_LEN]), AddressError> {
	if b.len() != LEN {
		return Err(AddressError::Length);
	}
	if b[0] != VERSION {
		return Err(AddressError::Version);
	}
	if Sha256::digest(&b[..LEN - 4])[..4] != b[LEN - 4..] {
		return Err(AddressError::Checksum);
	}
	let network_id = u64::from_be_bytes(b[1..9].try_into().map_err(|_| AddressError::Length)?);
	let owner_tag = digest_from_slice(&b[9..41]).ok_or(AddressError::OwnerTag)?;
	let ek: [u8; EK_LEN] = b[41..41 + EK_LEN]
		.try_into()
		.map_err(|_| AddressError::Length)?;
	if !validate_ek(&ek) {
		return Err(AddressError::PublicKey);
	}
	Ok((network_id, owner_tag, ek))
}

pub fn decode(text: &str) -> Result<(u64, Digest, [u8; EK_LEN]), AddressError> {
	let body = text.strip_prefix(PREFIX).ok_or(AddressError::Prefix)?;
	if body.len() != TEXT_LEN - PREFIX.len() {
		return Err(AddressError::Length);
	}
	from_bytes(&unbase64url(body).ok_or(AddressError::Encoding)?)
}

/// `decode`, refusing an address of another network.
pub fn decode_for(text: &str, network_id: u64) -> Result<(Digest, [u8; EK_LEN]), AddressError> {
	let (n, tag, ek) = decode(text)?;
	if n != network_id {
		return Err(AddressError::Network);
	}
	Ok((tag, ek))
}
