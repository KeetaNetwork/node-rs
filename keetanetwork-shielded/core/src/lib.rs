//! Keys, notes, hashing, note encryption, commitment tree and ABI of the Keeta shielded pool (SPEC b to e, i).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

/// Eight canonical KoalaBear elements.
pub type Digest = [u32; 8];

/// The KoalaBear prime, 2^31 - 2^24 + 1.
pub const P: u32 = 0x7f00_0001;

/// Domain-separation prefix of every KDF and derivation.
pub const KDF_ID: &[u8] = b"KEETA-SHIELDED-v1";

pub mod domain {
	pub const OWNER: u32 = 0x4b53_0101;
	pub const INNER: u32 = 0x4b53_0102;
	pub const CM: u32 = 0x4b53_0103;
	pub const NF: u32 = 0x4b53_0104;
}

pub mod config;
pub mod encode;
pub mod text;

#[cfg(feature = "abi")]
pub mod abi;

#[cfg(feature = "native")]
pub mod kdf;
#[cfg(feature = "native")]
pub mod note;
#[cfg(feature = "native")]
pub mod poseidon2;
#[cfg(feature = "native")]
pub mod tree;

#[cfg(feature = "hpke")]
pub mod address;
#[cfg(feature = "hpke")]
pub mod hpke;
#[cfg(feature = "hpke")]
pub mod keys;
