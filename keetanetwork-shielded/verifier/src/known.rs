//! The Keccak-256 fingerprints `p3_challenger::fs` binds into every transcript seed, for this configuration:
//! constants instead of rendering and hashing each pattern on every verification. A pattern or identity not
//! listed here is computed as before, so a missing entry costs gas, never a different transcript.

use p3_challenger::fs::InteractionPattern;
use p3_symmetric::CryptographicHasher;

use super::Sha256;

/// Keccak-256 of each algebra identity the transcripts name: KoalaBear, and its quintic extension.
const BASES: [(&[u8], [u8; 32]); 2] = [
	(b"p3-scalar-basis-v1", hex("cfa353fe66eeeae7600254a68073d57125abac3820fde7a3e32c84482b826469")),
	(b"p3-power-basis-v1:X^5+X^2-1", hex("48c459085d04b75c5b837fe5cf5ccb1652e7233ccb3f3a5d37ed85726717bcec")),
];

/// SHA-256 of a pattern's compact encoding, and its fingerprint (Keccak-256 of its rendering): the STARK's,
/// the PCS's and FRI's transcripts at this configuration.
const PATTERNS: [([u8; 32], [u8; 32]); 3] = [
	// the STARK
	(
		hex("65d6a904a205a43b15f3535009ec54e967720e494af8e2c94ee27969ee4fce5c"),
		hex("36e42641cb9be01978551bf3fe1932d577d7ee04a220d0331c8a0cbd216f4f02"),
	),
	// the PCS
	(
		hex("a2046c5b116e804076bbd4c6f6748d14b8dd1ff4c983f4850783f2a6df011407"),
		hex("043a5767aef2f899d3666c681c40122b650aa2f3faab86c3157d4987ce7a4b0e"),
	),
	// FRI
	(
		hex("1fb2f774bcc011582edfb6963a3f040468100a0dbb28535302bbe18410df6a2f"),
		hex("89faca771a218188c6a1febf4494c06eda15b73f5a1d50150c07a3c1a27455e8"),
	),
];

/// 32 bytes from 64 hex digits, at compile time.
const fn hex(digits: &str) -> [u8; 32] {
	const fn nibble(c: u8) -> u8 {
		match c {
			b'0'..=b'9' => c - b'0',
			b'a'..=b'f' => c - b'a' + 10,
			_ => panic!("not a lowercase hex digit"),
		}
	}
	let digits = digits.as_bytes();
	assert!(digits.len() == 64);
	let mut out = [0; 32];
	let mut i = 0;
	while i < 32 {
		out[i] = nibble(digits[2 * i]) << 4 | nibble(digits[2 * i + 1]);
		i += 1;
	}
	out
}

pub(crate) fn basis(id: &[u8]) -> Option<[u8; 32]> {
	BASES
		.iter()
		.find(|(known, _)| *known == id)
		.map(|(_, digest)| *digest)
}

pub(crate) fn pattern(pattern: &InteractionPattern) -> Option<[u8; 32]> {
	let key = Sha256.hash_slice(&pattern.compact_encoding());
	PATTERNS
		.iter()
		.find(|(known, _)| *known == key)
		.map(|(_, digest)| *digest)
}

#[unsafe(no_mangle)]
pub fn p3_fs_known_basis(id: &[u8]) -> Option<[u8; 32]> {
	let known = basis(id);
	#[cfg(test)]
	tests::record(known.is_some());
	known
}

#[unsafe(no_mangle)]
pub fn p3_fs_known_pattern_hash(pattern: &InteractionPattern) -> Option<[u8; 32]> {
	let known = self::pattern(pattern);
	#[cfg(test)]
	tests::record_pattern(pattern, known);
	known
}

#[cfg(test)]
mod tests {
	extern crate std;

	use std::cell::RefCell;
	use std::vec::Vec;

	use p3_challenger::fs::InteractionPattern;
	use p3_symmetric::CryptographicHasher;

	use crate::{PV_BYTES, check};

	std::thread_local! {
		static MISSES: RefCell<Vec<std::string::String>> = const { RefCell::new(Vec::new()) };
		static HITS: RefCell<usize> = const { RefCell::new(0) };
	}

	pub(super) fn record(hit: bool) {
		if hit {
			HITS.with(|hits| *hits.borrow_mut() += 1);
		} else {
			MISSES.with(|misses| misses.borrow_mut().push("an algebra identity".into()));
		}
	}

	pub(super) fn record_pattern(pattern: &InteractionPattern, known: Option<[u8; 32]>) {
		let computed = pattern.rendered_hash();
		match known {
			Some(digest) => {
				assert_eq!(digest, computed, "a listed fingerprint differs from the computed one");
				HITS.with(|hits| *hits.borrow_mut() += 1);
			}
			None => MISSES.with(|misses| {
				let key = crate::Sha256.hash_slice(&pattern.compact_encoding());
				misses
					.borrow_mut()
					.push(std::format!("pattern ({}, {})", hex(&key), hex(&computed)));
			}),
		}
	}

	fn hex(bytes: &[u8]) -> std::string::String {
		bytes.iter().map(|b| std::format!("0x{b:02x}, ")).collect()
	}

	fn vector(name: &str) -> Vec<u8> {
		let path = std::format!("{}/../vectors/proofs/{name}.bin", env!("CARGO_MANIFEST_DIR"));
		std::fs::read(&path).expect("the proof vectors")
	}

	#[test]
	fn the_listed_fingerprints_are_the_computed_ones_and_cover_every_transcript() {
		for name in ["transfer", "withdraw"] {
			let data = vector(name);
			assert!(data.len() > PV_BYTES);
			check(&data).expect("the vector verifies");
		}
		let misses = MISSES.with(|misses| misses.borrow().clone());
		assert!(misses.is_empty(), "computed instead of listed: {misses:#?}");
		assert!(HITS.with(|hits| *hits.borrow()) > 0);
	}

	#[test]
	fn the_listed_bases_are_keccak_of_the_identities() {
		let computed: Vec<[u8; 32]> = super::BASES
			.iter()
			.map(|(id, _)| p3_keccak::Keccak256Hash.hash_iter(id.iter().copied()))
			.collect();
		let listed: Vec<[u8; 32]> = super::BASES.iter().map(|(_, digest)| *digest).collect();
		assert_eq!(
			listed,
			computed,
			"{}",
			computed
				.iter()
				.map(|d| std::format!("[{}]\n", hex(d)))
				.collect::<std::string::String>()
		);
	}
}
