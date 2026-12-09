//! The proof's postcard encoding, read without serde: the same bytes, the same accepted inputs and the same
//! values as `postcard::take_from_bytes::<Proof<Config>>` with nothing left over, at a fraction of the cost.
//! Field elements and digests are copied as slices and then checked, instead of decoded one byte at a time.
//!
//! What postcard and Plonky3's `Deserialize` impls accept, and this reader too:
//! - lengths and `usize` are varints of up to 10 bytes, with non-canonical (zero-padded) forms accepted and a
//!   10th byte of at most 1;
//! - an `Option` tag is 0 or 1;
//! - a field element is 4 bytes, little-endian, its Montgomery form, below p; an extension element is 5 of them;
//! - a digest is 32 bytes; a Merkle cap holds a power-of-two number of them;
//! - unit-like fields (`PhantomData`) take no bytes;
//! - the opened values' preprocessed rows: no next row without a current row, a current row is not empty, and
//!   a next row is as wide.

use alloc::vec::Vec;

use p3_fri::{BatchMultiOpening, CommitPhaseMultiStep, FriProof};
use p3_merkle_tree::{MerkleCap, PrunedMerklePaths};
use p3_uni_stark::{Commitments, OpenedValues, PreprocessedOpenedValues, Proof};

use super::{Challenge, Config, P, Val, VerifyError};

type Cap = MerkleCap<Val, [u8; 32]>;
type Paths = PrunedMerklePaths<u8, 32>;
type Salts = Vec<Vec<Vec<Val>>>;
type Fri = FriProof<Challenge, super::ChallengeMmcs, Val, Vec<BatchMultiOpening<Val, super::ValMmcs>>>;

const VAL: usize = core::mem::size_of::<Val>();
const EXT: usize = core::mem::size_of::<Challenge>();

const _: () = assert!(cfg!(target_endian = "little") && VAL == 4 && EXT == 5 * VAL);

struct Reader<'a> {
	bytes: &'a [u8],
}

type Read<T> = Result<T, VerifyError>;

impl<'a> Reader<'a> {
	fn take(&mut self, n: usize) -> Read<&'a [u8]> {
		if n > self.bytes.len() {
			return Err(VerifyError::BadProofEncoding);
		}
		let (head, rest) = self.bytes.split_at(n);
		self.bytes = rest;
		Ok(head)
	}

	fn byte(&mut self) -> Read<u8> {
		Ok(self.take(1)?[0])
	}

	/// postcard's `u64` varint (`usize` on a 64-bit target).
	fn varint(&mut self) -> Read<usize> {
		let mut out: u64 = 0;
		for i in 0..10 {
			let byte = self.byte()?;
			out |= u64::from(byte & 0x7f) << (7 * i);
			if byte & 0x80 == 0 {
				if i == 9 && byte > 1 {
					return Err(VerifyError::BadProofEncoding);
				}
				return usize::try_from(out).map_err(|_| VerifyError::BadProofEncoding);
			}
		}
		Err(VerifyError::BadProofEncoding)
	}

	fn option(&mut self) -> Read<bool> {
		match self.byte()? {
			0 => Ok(false),
			1 => Ok(true),
			_ => Err(VerifyError::BadProofEncoding),
		}
	}

	/// `count` elements of `T`, each `size` bytes on the wire and in memory, copied as they are, then each
	/// `u32` word checked to be below p.
	fn words<T: Copy>(&mut self, count: usize) -> Read<Vec<T>> {
		let size = core::mem::size_of::<T>();
		let bytes = self.take(
			count
				.checked_mul(size)
				.ok_or(VerifyError::BadProofEncoding)?,
		)?;
		let mut out: Vec<T> = Vec::with_capacity(count);
		// SAFETY: `T` is `Val` or `Challenge`, `repr(transparent)` over `size / 4` `u32` words in their
		// little-endian Montgomery form, the encoding read here; `out` has room for `count` of them, and every
		// word is checked below p before the elements are made visible by `set_len`.
		unsafe {
			core::ptr::copy_nonoverlapping(bytes.as_ptr(), out.as_mut_ptr().cast::<u8>(), bytes.len());
			let words = core::slice::from_raw_parts(out.as_ptr().cast::<u32>(), bytes.len() / 4);
			if words.iter().any(|&word| word >= P) {
				return Err(VerifyError::BadProofEncoding);
			}
			out.set_len(count);
		}
		Ok(out)
	}

	fn val(&mut self) -> Read<Val> {
		Ok(self.words::<Val>(1)?[0])
	}

	fn vals(&mut self) -> Read<Vec<Val>> {
		let count = self.varint()?;
		self.words(count)
	}

	fn exts(&mut self) -> Read<Vec<Challenge>> {
		let count = self.varint()?;
		self.words(count)
	}

	fn digests(&mut self) -> Read<Vec<[u8; 32]>> {
		let count = self.varint()?;
		let bytes = self.take(count.checked_mul(32).ok_or(VerifyError::BadProofEncoding)?)?;
		Ok(bytes
			.chunks_exact(32)
			.map(|digest| digest.try_into().expect("32 bytes"))
			.collect())
	}

	/// A sequence of `count` elements, allocated as they are read rather than for the untrusted count.
	fn seq<T>(&mut self, mut element: impl FnMut(&mut Self) -> Read<T>) -> Read<Vec<T>> {
		let count = self.varint()?;
		let mut out = Vec::with_capacity(count.min(16));
		for _ in 0..count {
			out.push(element(self)?);
		}
		Ok(out)
	}

	fn opt<T>(&mut self, element: impl FnOnce(&mut Self) -> Read<T>) -> Read<Option<T>> {
		if self.option()? {
			Ok(Some(element(self)?))
		} else {
			Ok(None)
		}
	}

	fn cap(&mut self) -> Read<Cap> {
		let digests = self.digests()?;
		if !digests.len().is_power_of_two() {
			return Err(VerifyError::BadProofEncoding);
		}
		Ok(MerkleCap::new(digests))
	}

	fn paths(&mut self) -> Read<Paths> {
		Ok(PrunedMerklePaths { sibling_hashes: self.digests()? })
	}

	fn salts(&mut self) -> Read<Salts> {
		self.seq(|r| r.seq(Self::vals))
	}

	fn opened_values(&mut self) -> Read<OpenedValues<Challenge>> {
		let trace_local = self.exts()?;
		let trace_next = self.opt(Self::exts)?;
		let preprocessed_local = self.opt(Self::exts)?;
		let preprocessed_next = self.opt(Self::exts)?;
		let quotient_chunks = self.seq(Self::exts)?;
		let random = self.opt(Self::exts)?;
		let preprocessed = match (preprocessed_local, preprocessed_next) {
			(None, None) => None,
			(None, Some(_)) => return Err(VerifyError::BadProofEncoding),
			(Some(local), next) => {
				if local.is_empty() || next.as_ref().is_some_and(|next| next.len() != local.len()) {
					return Err(VerifyError::BadProofEncoding);
				}
				Some(PreprocessedOpenedValues { local, next })
			}
		};
		Ok(OpenedValues { trace_local, trace_next, preprocessed, quotient_chunks, random })
	}

	fn fri_proof(&mut self) -> Read<Fri> {
		let batch_pow_witness = self.val()?;
		let commit_phase_commits = self.seq(Self::cap)?;
		let commit_pow_witnesses = self.vals()?;
		let input_openings = self.seq(|r| {
			let opened_values = r.seq(|r| r.seq(Self::vals))?;
			let salts = r.salts()?;
			let paths = r.paths()?;
			Ok(BatchMultiOpening { opened_values, opening_proof: (salts, paths) })
		})?;
		let commit_phase_openings = self.seq(|r| {
			let sibling_values = r.seq(Self::exts)?;
			let salts = r.salts()?;
			let paths = r.paths()?;
			Ok(CommitPhaseMultiStep { sibling_values, opening_proof: (salts, paths) })
		})?;
		let final_poly = self.exts()?;
		let query_pow_witness = self.val()?;
		Ok(FriProof {
			batch_pow_witness,
			commit_phase_commits,
			commit_pow_witnesses,
			input_openings,
			commit_phase_openings,
			final_poly,
			query_pow_witness,
		})
	}
}

/// The proof `bytes` encode, all of them.
pub(crate) fn proof(bytes: &[u8]) -> Result<Proof<Config>, VerifyError> {
	let mut r = Reader { bytes };
	let commitments = Commitments { trace: r.cap()?, quotient_chunks: r.cap()?, random: r.opt(Reader::cap)? };
	let opened_values = r.opened_values()?;
	let random_openings = r.seq(|r| r.seq(|r| r.seq(Reader::exts)))?;
	let fri = r.fri_proof()?;
	let degree_bits = r.varint()?;
	let ood_pow_witness = r.val()?;
	if !r.bytes.is_empty() {
		return Err(VerifyError::BadProofEncoding);
	}
	Ok(Proof { commitments, opened_values, opening_proof: (random_openings, fri), degree_bits, ood_pow_witness })
}

#[cfg(test)]
mod tests {
	extern crate std;

	use alloc::vec::Vec;

	use rand::rngs::StdRng;
	use rand::{RngExt, SeedableRng};

	use super::proof;
	use crate::{Config, PV_BYTES, VerifyError};

	fn vector(name: &str) -> Vec<u8> {
		let path = std::format!("{}/../vectors/proofs/{name}.bin", env!("CARGO_MANIFEST_DIR"));
		std::fs::read(&path).expect("the proof vectors")[PV_BYTES..].to_vec()
	}

	/// The reader's outcome against postcard's: both refuse, or both give a proof with the same encoding.
	fn same(bytes: &[u8]) -> bool {
		let ours = proof(bytes);
		let theirs = match postcard::take_from_bytes::<p3_uni_stark::Proof<Config>>(bytes) {
			Ok((proof, [])) => Ok(proof),
			_ => Err(VerifyError::BadProofEncoding),
		};
		match (ours, theirs) {
			(Ok(ours), Ok(theirs)) => {
				postcard::to_allocvec(&ours).expect("encodes") == postcard::to_allocvec(&theirs).expect("encodes")
			}
			(Err(ours), Err(theirs)) => ours == theirs,
			_ => false,
		}
	}

	#[test]
	fn reads_the_vectors_as_postcard_does() {
		for name in ["transfer", "withdraw"] {
			let bytes = vector(name);
			assert!(proof(&bytes).is_ok());
			assert!(same(&bytes));
		}
	}

	#[test]
	fn accepts_and_refuses_exactly_what_postcard_does() {
		let mut rng = StdRng::seed_from_u64(7);
		let mut cases = 0;
		for name in ["transfer", "withdraw"] {
			let bytes = vector(name);
			for cut in 0..bytes.len() {
				if cut < 4096 || cut % 61 == 0 {
					assert!(same(&bytes[..cut]), "{name} cut at {cut}");
					cases += 1;
				}
			}
			for _ in 0..20_000 {
				let mut mutated = bytes.clone();
				match rng.random_range(0..6u32) {
					0 => {
						let at = rng.random_range(0..mutated.len());
						mutated[at] ^= 1 << rng.random_range(0..8u32);
					}
					1 => {
						let at = rng.random_range(0..mutated.len());
						mutated[at] = [0, 1, 2, 0x7f, 0x80, 0xff][rng.random_range(0..6usize)];
					}
					2 => {
						let at = rng.random_range(0..=mutated.len());
						mutated.insert(at, rng.random());
					}
					3 => {
						let at = rng.random_range(0..mutated.len());
						mutated.remove(at);
					}
					4 => {
						// Lengths and tags sit in the first bytes of each part: hit them more often.
						let at = rng.random_range(0..mutated.len().min(400));
						mutated[at] = rng.random();
					}
					_ => {
						for _ in 0..rng.random_range(2..8u32) {
							let at = rng.random_range(0..mutated.len());
							mutated[at] = rng.random();
						}
					}
				}
				assert!(same(&mutated), "{name}: a mutation decoded differently");
				cases += 1;
			}
			mutated_varints(&bytes);
		}
		std::println!("decoder: {cases} inputs, same outcome as postcard");
	}

	/// Every length re-encoded in a longer, zero-padded form is still accepted, with the same values.
	fn mutated_varints(bytes: &[u8]) {
		// The first byte is the trace cap's length (1): as 0x81 0x00 it is the same number.
		let mut padded = Vec::from([0x81, 0x00]);
		padded.extend_from_slice(&bytes[1..]);
		assert_eq!(bytes[0], 1);
		assert!(proof(&padded).is_ok());
		assert!(same(&padded));
		// Ten bytes, the last above 1: refused by both.
		let mut long = Vec::from([0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02]);
		long.extend_from_slice(&bytes[1..]);
		assert!(proof(&long).is_err());
		assert!(same(&long));
	}
}
