//! KoalaBear Poseidon2 width 16 (Plonky3 default constants), sponge hash H and Jive_2 compression C (SPEC b).

use p3_field::PrimeField32;
use p3_koala_bear::{KoalaBear, Poseidon2KoalaBear, default_koalabear_poseidon2_16};
use p3_symmetric::Permutation;

use crate::{Digest, P};

pub const MAX_HASH_LEN: usize = 1024;

/// A reusable permutation instance; the free functions build one per call.
pub struct Poseidon2 {
	perm: Poseidon2KoalaBear<16>,
}

impl Default for Poseidon2 {
	fn default() -> Self {
		Self::new()
	}
}

impl Poseidon2 {
	pub fn new() -> Self {
		Self { perm: default_koalabear_poseidon2_16() }
	}

	/// Panics on a non-canonical element.
	pub fn permute(&self, s: &mut [u32; 16]) {
		let mut st = s.map(|x| {
			assert!(x < P, "non-canonical element");
			KoalaBear::new(x)
		});
		self.perm.permute_mut(&mut st);
		for (o, x) in s.iter_mut().zip(st) {
			*o = x.as_canonical_u32();
		}
	}

	/// Panics unless 1 <= x.len() <= 1024.
	pub fn hash(&self, dom: u32, x: &[u32]) -> Digest {
		assert!(!x.is_empty() && x.len() <= MAX_HASH_LEN, "hash input length out of range");
		let mut s = [0u32; 16];
		s[8] = dom;
		s[9] = x.len() as u32;
		for chunk in x.chunks(8) {
			s[..8].fill(0);
			s[..chunk.len()].copy_from_slice(chunk);
			self.permute(&mut s);
		}
		first8(&s)
	}

	pub fn compress(&self, l: &Digest, r: &Digest) -> Digest {
		let mut t = [0u32; 16];
		t[..8].copy_from_slice(l);
		t[8..].copy_from_slice(r);
		self.permute(&mut t);
		core::array::from_fn(|i| add(add(l[i], r[i]), add(t[i], t[8 + i])))
	}
}

const fn add(a: u32, b: u32) -> u32 {
	let s = a + b;
	if s >= P {
		s - P
	} else {
		s
	}
}

fn first8(s: &[u32; 16]) -> Digest {
	core::array::from_fn(|i| s[i])
}

pub fn permute(s: &mut [u32; 16]) {
	Poseidon2::new().permute(s);
}

pub fn hash(dom: u32, x: &[u32]) -> Digest {
	Poseidon2::new().hash(dom, x)
}

pub fn compress(l: &Digest, r: &Digest) -> Digest {
	Poseidon2::new().compress(l, r)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn permutation_matches_the_plonky3_known_answer() {
		let mut s = [
			894848333, 1437655012, 1200606629, 1690012884, 71131202, 1749206695, 1717947831, 120589055, 19776022,
			42382981, 1831865506, 724844064, 171220207, 1299207443, 227047920, 1783754913,
		];
		permute(&mut s);
		assert_eq!(
			s,
			[
				1934285469, 604889435, 133449501, 1026180808, 1830659359, 176667110, 1391183747, 351743874, 1238264085,
				1292768839, 2023573270, 1201586780, 1360691759, 1230682461, 748270449, 651545025
			]
		);
	}

	#[test]
	fn hash_separates_domains_and_lengths() {
		let x = [1u32, 2, 3];
		assert_ne!(hash(1, &x), hash(2, &x));
		assert_ne!(hash(1, &x), hash(1, &[1, 2, 3, 0]));
	}

	#[test]
	fn compression_feeds_forward() {
		let l = [1u32; 8];
		let r = [2u32; 8];
		let mut t = [1u32, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2];
		permute(&mut t);
		let c = compress(&l, &r);
		for i in 0..8 {
			assert_eq!(u64::from(c[i]), (3 + u64::from(t[i]) + u64::from(t[8 + i])) % u64::from(P));
		}
	}
}
