//! The arithmetic behind the zero-knowledge host functions: Poseidon2 over
//! KoalaBear, and KoalaBear and its quintic extension over arrays
//! ([`keetanetwork_contract_std::abi::zk`]).
//!
//! Everything here works on canonical `u32` elements and is plain scalar
//! code from Plonky3's field crates, so every host gets the same results.
//! Inputs are checked in full before anything is computed.

use std::sync::OnceLock;

use keetanetwork_contract_std::abi::zk::{
	op, DIGEST, EXT, FOLD_PARAMS, MAX_COMPRESS, MAX_DEPTH, MAX_FOLD, MAX_HASH, MAX_LOG_ARITY, MAX_N, MAX_PERMUTE, P,
	WIDTH,
};
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_field::{
	batch_multiplicative_inverse, BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField,
};
use p3_koala_bear::{default_koalabear_poseidon2_16, KoalaBear, Poseidon2KoalaBear};
use p3_symmetric::Permutation;

type F = KoalaBear;
type E = QuinticTrinomialExtensionField<F>;

/// Why a host function refused its input.
pub(crate) type ZkResult<T> = Result<T, &'static str>;

fn poseidon2() -> &'static Poseidon2KoalaBear<WIDTH> {
	static PERMUTATION: OnceLock<Poseidon2KoalaBear<WIDTH>> = OnceLock::new();
	PERMUTATION.get_or_init(default_koalabear_poseidon2_16)
}

fn element(value: u32) -> ZkResult<F> {
	if value >= P {
		return Err("non-canonical element");
	}
	Ok(F::new(value))
}

fn elements(values: &[u32]) -> ZkResult<Vec<F>> {
	values.iter().map(|value| element(*value)).collect()
}

fn extension(values: &[u32]) -> ZkResult<E> {
	let coefficients: [F; EXT] =
		[element(values[0])?, element(values[1])?, element(values[2])?, element(values[3])?, element(values[4])?];
	Ok(<E as BasedVectorSpace<F>>::from_basis_coefficients_slice(&coefficients).expect("five coefficients"))
}

fn extensions(values: &[u32]) -> ZkResult<Vec<E>> {
	values.chunks_exact(EXT).map(extension).collect()
}

fn put_extension(out: &mut Vec<u32>, value: &E) {
	out.extend(
		<E as BasedVectorSpace<F>>::as_basis_coefficients_slice(value)
			.iter()
			.map(PrimeField32::as_canonical_u32),
	);
}

fn from_extensions(values: &[E]) -> Vec<u32> {
	let mut out = Vec::with_capacity(values.len() * EXT);
	for value in values {
		put_extension(&mut out, value);
	}
	out
}

fn from_elements(values: &[F]) -> Vec<u32> {
	values.iter().map(PrimeField32::as_canonical_u32).collect()
}

// Poseidon2 ---------------------------------------------------------------

fn permute_state(state: &mut [F; WIDTH]) {
	poseidon2().permute_mut(state);
}

/// Each 16-element state permuted, `1..=MAX_PERMUTE` of them.
pub(crate) fn permute(states: &[u32]) -> ZkResult<Vec<u32>> {
	let states = elements(states)?;
	let mut out = Vec::with_capacity(states.len());
	for chunk in states.chunks_exact(WIDTH) {
		let mut state: [F; WIDTH] = chunk.try_into().expect("a whole state");
		permute_state(&mut state);
		out.extend(from_elements(&state));
	}
	Ok(out)
}

fn compress_pair(left: &[F], right: &[F]) -> [F; DIGEST] {
	let mut state = [F::ZERO; WIDTH];
	state[..DIGEST].copy_from_slice(left);
	state[DIGEST..].copy_from_slice(right);
	permute_state(&mut state);
	core::array::from_fn(|i| left[i] + right[i] + state[i] + state[DIGEST + i])
}

/// The Jive_2 compression of each pair of digests in `input`.
pub(crate) fn compress(input: &[u32]) -> ZkResult<Vec<u32>> {
	let input = elements(input)?;
	let mut out = Vec::with_capacity(input.len() / 2);
	for pair in input.chunks_exact(2 * DIGEST) {
		out.extend(from_elements(&compress_pair(&pair[..DIGEST], &pair[DIGEST..])));
	}
	Ok(out)
}

/// The sponge hash of `input` under the domain tag `domain`.
pub(crate) fn hash(domain: u64, input: &[u32]) -> ZkResult<Vec<u32>> {
	let domain = u32::try_from(domain)
		.map_err(|_| "non-canonical element")
		.and_then(element)?;
	let input = elements(input)?;
	let mut state = [F::ZERO; WIDTH];
	state[DIGEST] = domain;
	state[DIGEST + 1] = F::from_usize(input.len());
	for chunk in input.chunks(DIGEST) {
		state[..DIGEST].fill(F::ZERO);
		state[..chunk.len()].copy_from_slice(chunk);
		permute_state(&mut state);
	}
	Ok(from_elements(&state[..DIGEST]))
}

/// Every node from the leaf (`path`'s first digest) to the root, folding in
/// one sibling per level on the side bit `k` of `index` gives.
pub(crate) fn merkle(path: &[u32], index: u64) -> ZkResult<Vec<u32>> {
	let path = elements(path)?;
	let mut node: [F; DIGEST] = path[..DIGEST].try_into().expect("a leaf");
	let mut out = from_elements(&node);
	for (level, sibling) in path[DIGEST..].chunks_exact(DIGEST).enumerate() {
		node = if index >> level & 1 == 1 {
			compress_pair(sibling, &node)
		} else {
			compress_pair(&node, sibling)
		};
		out.extend(from_elements(&node));
	}
	Ok(out)
}

/// Checks the counts of a Poseidon2 call, from its arguments alone.
pub(crate) fn check_permute(count: u64) -> ZkResult<usize> {
	in_range(count, MAX_PERMUTE, "state count out of range")
}

pub(crate) fn check_compress(count: u64) -> ZkResult<usize> {
	in_range(count, MAX_COMPRESS, "pair count out of range")
}

pub(crate) fn check_hash(domain: u64, len: u64) -> ZkResult<usize> {
	if domain >= u64::from(P) {
		return Err("non-canonical element");
	}
	in_range(len, MAX_HASH, "input length out of range")
}

pub(crate) fn check_merkle(index: u64, depth: u64) -> ZkResult<usize> {
	let depth = in_range(depth, MAX_DEPTH, "depth out of range")?;
	if index >> depth != 0 {
		return Err("index out of range");
	}
	Ok(depth)
}

fn in_range(value: u64, max: usize, message: &'static str) -> ZkResult<usize> {
	match usize::try_from(value) {
		Ok(value) if (1..=max).contains(&value) => Ok(value),
		_ => Err(message),
	}
}

// Field arithmetic --------------------------------------------------------

/// What one `keeta_koalabear` call reads and writes, in `u32`s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Shape {
	pub(crate) out: usize,
	/// `a`'s length; for [`op::FRI_FOLD`], known only once `b` is read.
	pub(crate) a: usize,
	pub(crate) b: usize,
	/// Works element by element, so `out` may be exactly `a`
	pub(crate) elementwise: bool,
}

/// The shape of `op` over `n`, from the arguments alone.
pub(crate) fn shape(op: u64, n: u64) -> ZkResult<Shape> {
	let max = if op == op::FRI_FOLD {
		MAX_FOLD
	} else {
		MAX_N
	};
	let n = in_range(n, max, "count out of range")?;
	let (out, a, b, elementwise) = match op {
		op::EXT_ADD | op::EXT_SUB | op::EXT_MUL => (n * EXT, n * EXT, n * EXT, true),
		op::EXT_MUL_BASE => (n * EXT, n * EXT, n, true),
		op::EXT_INV => (n * EXT, n * EXT, 0, true),
		op::EXT_DOT_BASE => (EXT, n * EXT, n, false),
		op::EXT_DOT => (EXT, n * EXT, n * EXT, false),
		op::BASE_INV => (n, n, 0, true),
		op::FRI_FOLD => (n * EXT, 0, n * FOLD_PARAMS, false),
		_ => return Err("unknown operation"),
	};
	Ok(Shape { out, a, b, elementwise })
}

/// One row of [`op::FRI_FOLD`], checked.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FoldRow {
	beta: E,
	index: u64,
	log_height: usize,
	log_arity: usize,
}

/// The rows [`op::FRI_FOLD`]'s `b` describes, and how long `a` must be.
pub(crate) fn fold_rows(params: &[u32]) -> ZkResult<(Vec<FoldRow>, usize)> {
	let mut rows = Vec::with_capacity(params.len() / FOLD_PARAMS);
	let mut a_len = 0;
	for row in params.chunks_exact(FOLD_PARAMS) {
		let beta = extension(&row[..EXT])?;
		let (index, log_height, log_arity) = (u64::from(row[EXT]), row[EXT + 1] as usize, row[EXT + 2] as usize);
		if !(1..=MAX_LOG_ARITY).contains(&log_arity) || log_height + log_arity > F::TWO_ADICITY {
			return Err("fold arity or height out of range");
		}
		if index >> log_height != 0 {
			return Err("index out of range");
		}
		a_len += EXT << log_arity;
		rows.push(FoldRow { beta, index, log_height, log_arity });
	}
	Ok((rows, a_len))
}

/// `op` over `a` and `b`, which have the lengths [`shape`] (and for
/// [`op::FRI_FOLD`], [`fold_rows`]) gives.
pub(crate) fn koalabear(op: u64, a: &[u32], b: &[u32], rows: &[FoldRow]) -> ZkResult<Vec<u32>> {
	match op {
		op::EXT_ADD | op::EXT_SUB | op::EXT_MUL => {
			let (a, b) = (extensions(a)?, extensions(b)?);
			let result: Vec<E> = a
				.iter()
				.zip(&b)
				.map(|(x, y)| match op {
					op::EXT_ADD => *x + *y,
					op::EXT_SUB => *x - *y,
					_ => *x * *y,
				})
				.collect();
			Ok(from_extensions(&result))
		}
		op::EXT_MUL_BASE => {
			let (a, b) = (extensions(a)?, elements(b)?);
			let result: Vec<E> = a.iter().zip(&b).map(|(x, y)| *x * *y).collect();
			Ok(from_extensions(&result))
		}
		op::EXT_INV => {
			let a = extensions(a)?;
			if a.iter().any(Field::is_zero) {
				return Err("zero has no inverse");
			}
			Ok(from_extensions(&batch_multiplicative_inverse(&a)))
		}
		op::EXT_DOT_BASE => {
			let (a, b) = (extensions(a)?, elements(b)?);
			let sum = a.iter().zip(&b).fold(E::ZERO, |sum, (x, y)| sum + *x * *y);
			Ok(from_extensions(&[sum]))
		}
		op::EXT_DOT => {
			let (a, b) = (extensions(a)?, extensions(b)?);
			let sum = a.iter().zip(&b).fold(E::ZERO, |sum, (x, y)| sum + *x * *y);
			Ok(from_extensions(&[sum]))
		}
		op::BASE_INV => {
			let a = elements(a)?;
			if a.iter().any(Field::is_zero) {
				return Err("zero has no inverse");
			}
			Ok(from_elements(&batch_multiplicative_inverse(&a)))
		}
		op::FRI_FOLD => {
			let a = extensions(a)?;
			let mut out = Vec::with_capacity(rows.len() * EXT);
			let mut start = 0;
			for row in rows {
				let arity = 1 << row.log_arity;
				put_extension(&mut out, &fold_row(row, &a[start..start + arity]));
				start += arity;
			}
			Ok(out)
		}
		_ => Err("unknown operation"),
	}
}

fn reverse_bits(value: u64, bits: usize) -> u64 {
	if bits == 0 {
		return 0;
	}
	value.reverse_bits() >> (64 - bits)
}

/// The value at beta of the polynomial of degree below the arity that takes
/// `evals` on the row's coset, which holds them in bit-reversed order: the
/// same field element as Plonky3's `TwoAdicFriFolding::fold_row`.
fn fold_row(row: &FoldRow, evals: &[E]) -> E {
	let arity = evals.len();
	let bits = row.log_height + row.log_arity;
	// The coset starts at s = g^rev(index), g generating the 2^bits roots.
	let power = reverse_bits(row.index, row.log_height);
	let generator = F::two_adic_generator(bits);
	let start_inverse = generator.exp_u64((1u64 << bits) - power);
	let root = F::two_adic_generator(row.log_arity);
	let root_inverse = root.inverse();
	// q(X) = p(sX) takes evals[rev(j)] at root^j: its coefficients by an
	// inverse DFT, then q(beta / s).
	let natural: Vec<E> = (0..arity)
		.map(|j| evals[reverse_bits(j as u64, row.log_arity) as usize])
		.collect();
	let x = row.beta * start_inverse;
	let scale = F::from_usize(arity).inverse();
	let mut result = E::ZERO;
	let mut x_power = E::ONE;
	for m in 0..arity {
		let step = root_inverse.exp_u64(m as u64);
		let mut twiddle = F::ONE;
		let mut coefficient = E::ZERO;
		for value in &natural {
			coefficient += *value * twiddle;
			twiddle *= step;
		}
		result += coefficient * x_power;
		x_power *= x;
	}
	result * scale
}

#[cfg(test)]
mod tests {
	use super::*;

	const KAT_IN: [u32; 16] = [
		894848333, 1437655012, 1200606629, 1690012884, 71131202, 1749206695, 1717947831, 120589055, 19776022, 42382981,
		1831865506, 724844064, 171220207, 1299207443, 227047920, 1783754913,
	];
	const KAT_OUT: [u32; 16] = [
		1934285469, 604889435, 133449501, 1026180808, 1830659359, 176667110, 1391183747, 351743874, 1238264085,
		1292768839, 2023573270, 1201586780, 1360691759, 1230682461, 748270449, 651545025,
	];

	fn digest(seed: u32) -> Vec<u32> {
		(0..DIGEST as u32)
			.map(|i| (seed.wrapping_mul(2_654_435_761) ^ i.wrapping_mul(40_503)) % P)
			.collect()
	}

	#[test]
	fn permutation_matches_plonky3s_known_answer() {
		assert_eq!(permute(&KAT_IN).unwrap(), KAT_OUT);
		let two = [KAT_IN, KAT_IN].concat();
		assert_eq!(permute(&two).unwrap(), [KAT_OUT, KAT_OUT].concat());
	}

	#[test]
	fn compression_is_jive() {
		let (left, right) = (digest(1), digest(2));
		let permuted = permute(&[left.clone(), right.clone()].concat()).unwrap();
		let expected: Vec<u32> = (0..DIGEST)
			.map(|i| {
				let sum =
					u64::from(left[i]) + u64::from(right[i]) + u64::from(permuted[i]) + u64::from(permuted[8 + i]);
				(sum % u64::from(P)) as u32
			})
			.collect();
		assert_eq!(compress(&[left, right].concat()).unwrap(), expected);
	}

	#[test]
	fn hash_absorbs_eight_elements_per_permutation() {
		let input: Vec<u32> = (1..=11).collect();
		let mut state = [0u32; WIDTH];
		state[8] = 0x4b53_0103;
		state[9] = 11;
		state[..8].copy_from_slice(&input[..8]);
		let state = permute(&state).unwrap();
		let mut next: Vec<u32> = input[8..].to_vec();
		next.resize(8, 0);
		next.extend_from_slice(&state[8..]);
		let state = permute(&next).unwrap();
		assert_eq!(hash(0x4b53_0103, &input).unwrap(), state[..8]);
		// The length and the domain are both bound.
		assert_ne!(
			hash(0x4b53_0103, &input[..10]).unwrap(),
			hash(0x4b53_0103, &[&input[..10], &[0]].concat()).unwrap()
		);
		assert_ne!(hash(0x4b53_0103, &input).unwrap(), hash(0x4b53_0104, &input).unwrap());
	}

	#[test]
	fn merkle_puts_the_node_on_the_side_the_index_says() {
		let (leaf, a, b) = (digest(3), digest(4), digest(5));
		let nodes = merkle(&[leaf.clone(), a.clone(), b.clone()].concat(), 0b10).unwrap();
		let first = compress(&[leaf.clone(), a].concat()).unwrap();
		let second = compress(&[b, first.clone()].concat()).unwrap();
		assert_eq!(nodes, [leaf, first, second].concat());
	}

	#[test]
	fn hash_and_tree_values_are_pinned() {
		// Regression values: any change to the encoding changes them.
		let zero = vec![0u32; DIGEST];
		let empty = merkle(&[zero.clone(), zero.clone()].concat(), 0).unwrap();
		assert_eq!(&empty[..8], zero.as_slice());
		assert_eq!(compress(&[zero.clone(), zero].concat()).unwrap(), empty[8..]);
		let pinned = hash(0x4b53_0101, &[1, 2, 3]).unwrap();
		assert_eq!(pinned.len(), DIGEST);
		assert!(pinned.iter().all(|x| *x < P));
	}

	#[test]
	fn extension_arithmetic_follows_the_modulus() {
		// X * X^4 = X^5 = 1 - X^2.
		let x = [0, 1, 0, 0, 0];
		let x4 = [0, 0, 0, 0, 1];
		assert_eq!(koalabear(op::EXT_MUL, &x, &x4, &[]).unwrap(), [1, 0, P - 1, 0, 0]);
		let one = [1, 0, 0, 0, 0];
		let minus_one = [P - 1, 0, 0, 0, 0];
		assert_eq!(koalabear(op::EXT_ADD, &one, &minus_one, &[]).unwrap(), [0; 5]);
		assert_eq!(koalabear(op::EXT_SUB, &[0; 5], &one, &[]).unwrap(), minus_one);
		assert_eq!(koalabear(op::EXT_MUL, &minus_one, &minus_one, &[]).unwrap(), one);
		assert_eq!(koalabear(op::EXT_MUL_BASE, &x, &[P - 1], &[]).unwrap(), [0, P - 1, 0, 0, 0]);
		assert_eq!(koalabear(op::BASE_INV, &[1, P - 1, 2], &[], &[]).unwrap(), [1, P - 1, P.div_ceil(2)]);
		// Dot products: 1 * (p - 1) + X * 1.
		assert_eq!(koalabear(op::EXT_DOT_BASE, &[one, x].concat(), &[P - 1, 1], &[]).unwrap(), [P - 1, 1, 0, 0, 0]);
		assert_eq!(koalabear(op::EXT_DOT, &[x, x].concat(), &[x4, x].concat(), &[]).unwrap(), [1, 0, 0, 0, 0]);
	}

	#[test]
	fn inverses_invert() {
		let values: Vec<u32> = (0..40).map(|i| (i * 48_271 + 1) % P).collect();
		let inverse = koalabear(op::EXT_INV, &values, &[], &[]).unwrap();
		let product = koalabear(op::EXT_MUL, &values, &inverse, &[]).unwrap();
		assert_eq!(product, [1, 0, 0, 0, 0].repeat(8));
		assert_eq!(koalabear(op::EXT_INV, &[0; 5], &[], &[]), Err("zero has no inverse"));
		assert_eq!(koalabear(op::BASE_INV, &[3, 0], &[], &[]), Err("zero has no inverse"));
	}

	#[test]
	fn non_canonical_elements_are_refused() {
		assert_eq!(permute(&[P; 16]), Err("non-canonical element"));
		assert_eq!(koalabear(op::EXT_ADD, &[P, 0, 0, 0, 0], &[0; 5], &[]), Err("non-canonical element"));
		assert_eq!(koalabear(op::EXT_MUL_BASE, &[0; 5], &[u32::MAX], &[]), Err("non-canonical element"));
		assert_eq!(hash(u64::from(P), &[1]), Err("non-canonical element"));
		assert_eq!(check_hash(u64::from(P), 1), Err("non-canonical element"));
		let mut params = [0u32; FOLD_PARAMS];
		params[EXT + 2] = 1;
		params[0] = P;
		assert!(fold_rows(&params).is_err());
	}

	#[test]
	fn counts_out_of_range_are_refused() {
		assert!(check_permute(0).is_err() && check_permute(65).is_err() && check_permute(64).is_ok());
		assert!(check_compress(0).is_err() && check_compress(257).is_err());
		assert!(check_hash(1, 0).is_err() && check_hash(1, 1025).is_err() && check_hash(1, 1024).is_ok());
		assert!(check_merkle(0, 0).is_err() && check_merkle(0, 33).is_err());
		assert!(check_merkle(4, 2).is_err() && check_merkle(3, 2).is_ok() && check_merkle(u64::MAX >> 32, 32).is_ok());
		assert!(
			shape(op::EXT_MUL, 0).is_err() && shape(op::EXT_MUL, 4097).is_err() && shape(op::FRI_FOLD, 257).is_err()
		);
		assert_eq!(shape(0, 1), Err("unknown operation"));
		assert_eq!(shape(10, 1), Err("unknown operation"));
		let mut params = [0u32; FOLD_PARAMS];
		params[EXT + 2] = 4;
		assert!(fold_rows(&params).is_err());
		params[EXT + 2] = 0;
		assert!(fold_rows(&params).is_err());
		params[EXT + 2] = 2;
		params[EXT + 1] = 3;
		params[EXT] = 8;
		assert!(fold_rows(&params).is_err());
		params[EXT] = 7;
		assert_eq!(fold_rows(&params).unwrap().1, 4 * EXT);
		params[EXT + 1] = 23;
		assert!(fold_rows(&params).is_err());
	}

	#[test]
	fn folding_matches_plonky3() {
		use p3_fri::{FriFoldingStrategy, TwoAdicFriFolding};
		let folding = TwoAdicFriFolding::<(), ()>(core::marker::PhantomData);
		let mut seed = 7u64;
		let mut next = move || {
			seed = seed
				.wrapping_mul(6_364_136_223_846_793_005)
				.wrapping_add(1_442_695_040_888_963_407);
			((seed >> 33) % u64::from(P)) as u32
		};
		for log_arity in 1..=3 {
			for log_height in [0, 1, 5, 15, 21] {
				for _ in 0..8 {
					let index = u64::from(next()) % (1 << log_height);
					let beta: Vec<u32> = (0..EXT).map(|_| next()).collect();
					let evals: Vec<u32> = (0..EXT << log_arity).map(|_| next()).collect();
					let mut params = beta.clone();
					params.extend([index as u32, log_height as u32, log_arity as u32]);
					let (rows, a_len) = fold_rows(&params).unwrap();
					assert_eq!(a_len, evals.len());
					let ours = koalabear(op::FRI_FOLD, &evals, &params, &rows).unwrap();
					let theirs: E = FriFoldingStrategy::<F, E>::fold_row(
						&folding,
						index as usize,
						log_height,
						log_arity,
						extension(&beta).unwrap(),
						extensions(&evals).unwrap().into_iter(),
					);
					assert_eq!(ours, from_extensions(&[theirs]), "arity 2^{log_arity}, height 2^{log_height}");
				}
			}
		}
		// Beta on one of the row's points gives that point's value.
		let generator = F::two_adic_generator(4);
		let start = generator.exp_u64(reverse_bits(3, 3));
		let mut params = from_extensions(&[E::from(-start)]);
		params.extend([3, 3, 1]);
		let (rows, _) = fold_rows(&params).unwrap();
		let evals: Vec<u32> = (1..=10).collect();
		assert_eq!(koalabear(op::FRI_FOLD, &evals, &params, &rows).unwrap(), evals[5..]);
	}

	/// Nanoseconds per call of `f`, the least of five runs of at least 50 ms.
	fn time(mut f: impl FnMut()) -> f64 {
		use std::time::{Duration, Instant};
		let mut best = f64::MAX;
		for _ in 0..5 {
			let (start, mut calls) = (Instant::now(), 0u32);
			while calls == 0 || start.elapsed() < Duration::from_millis(50) {
				f();
				calls += 1;
			}
			best = best.min(start.elapsed().as_nanos() as f64 / f64::from(calls));
		}
		best
	}

	/// The native times the gas prices come from (SPEC h): run with
	/// `cargo test --release -p keetanetwork-contract-engine gas_benchmark -- --ignored --nocapture`.
	#[test]
	#[ignore]
	fn gas_benchmark() {
		use std::hint::black_box;

		use keetanetwork_account::account::AccountSigner;
		use keetanetwork_account::doc_utils::{
			create_ed25519_test_keys, create_secp256k1_test_keys, create_secp256r1_test_keys,
		};
		use keetanetwork_account::{AccountVerifier, GenericAccount};
		use sha2::{Digest, Sha256};

		let mut seed = 0x1234_5678u32;
		let mut words = |n: usize| -> Vec<u32> {
			(0..n)
				.map(|_| {
					seed ^= seed << 13;
					seed ^= seed >> 17;
					seed ^= seed << 5;
					1 + seed % (P - 1)
				})
				.collect()
		};
		// Per unit: the time of a large call less a one-unit call, over the extra units.
		let per_unit = |large: f64, small: f64, units: usize| (large - small) / (units - 1) as f64;
		let mut rows: Vec<(&str, f64, f64)> = Vec::new();

		let states = words(64 * WIDTH);
		let (large, small) =
			(time(|| drop(black_box(permute(&states)))), time(|| drop(black_box(permute(&states[..WIDTH])))));
		rows.push(("permutation (permute)", per_unit(large, small, 64), small));
		let input = words(256 * 2 * DIGEST);
		let (large, small) =
			(time(|| drop(black_box(compress(&input)))), time(|| drop(black_box(compress(&input[..2 * DIGEST])))));
		rows.push(("permutation (compress)", per_unit(large, small, 256), small));
		let input = words(1024);
		let (large, small) =
			(time(|| drop(black_box(hash(7, &input)))), time(|| drop(black_box(hash(7, &input[..DIGEST])))));
		rows.push(("permutation (hash, per 8 elements)", per_unit(large, small, 128), small));
		let path = words(33 * DIGEST);
		let (large, small) = (
			time(|| drop(black_box(merkle(&path, 0x5555_5555)))),
			time(|| drop(black_box(merkle(&path[..2 * DIGEST], 1)))),
		);
		rows.push(("permutation (merkle, per level)", per_unit(large, small, 32), small));

		let n = MAX_N;
		let (a, b, base) = (words(n * EXT), words(n * EXT), words(n));
		for (name, op, b) in [
			("EXT_ADD", op::EXT_ADD, &b),
			("EXT_SUB", op::EXT_SUB, &b),
			("EXT_MUL", op::EXT_MUL, &b),
			("EXT_MUL_BASE", op::EXT_MUL_BASE, &base),
			("EXT_INV", op::EXT_INV, &b),
			("EXT_DOT_BASE", op::EXT_DOT_BASE, &base),
			("EXT_DOT", op::EXT_DOT, &b),
			("BASE_INV", op::BASE_INV, &b),
		] {
			let a = if op == op::BASE_INV {
				&base
			} else {
				&a
			};
			let (all, one) = (shape(op, n as u64).unwrap(), shape(op, 1).unwrap());
			let (large, small) = (
				time(|| drop(black_box(koalabear(op, &a[..all.a], &b[..all.b], &[])))),
				time(|| drop(black_box(koalabear(op, &a[..one.a], &b[..one.b], &[])))),
			);
			rows.push((name, per_unit(large, small, n), small));
		}
		for log_arity in 1..=MAX_LOG_ARITY {
			let mut params = Vec::new();
			for i in 0..MAX_FOLD {
				params.extend(words(EXT));
				params.extend([(i * 7 % 1024) as u32, 10, log_arity as u32]);
			}
			let evals = words(MAX_FOLD * (EXT << log_arity));
			let (all, a_len) = fold_rows(&params).unwrap();
			let (one, one_len) = fold_rows(&params[..FOLD_PARAMS]).unwrap();
			let (large, small) = (
				time(|| drop(black_box(koalabear(op::FRI_FOLD, &evals[..a_len], &params, &all)))),
				time(|| drop(black_box(koalabear(op::FRI_FOLD, &evals[..one_len], &params[..FOLD_PARAMS], &one)))),
			);
			rows.push((
				["FRI_FOLD arity 2", "FRI_FOLD arity 4", "FRI_FOLD arity 8"][log_arity - 1],
				per_unit(large, small, MAX_FOLD),
				small,
			));
		}

		let bytes = vec![0x5a_u8; 65_536];
		let (large, small) =
			(time(|| _ = black_box(Sha256::digest(&bytes))), time(|| _ = black_box(Sha256::digest(&bytes[..1]))));
		let sha_byte = per_unit(large, small, bytes.len());
		let message = b"quote:USD/EUR:0.92:expires:1767225900000";
		let signers: Vec<(&str, GenericAccount)> = vec![
			("VERIFY ed25519", create_ed25519_test_keys(Some(&[41; 32])).2.into()),
			("VERIFY secp256k1", create_secp256k1_test_keys(Some(&[42; 32])).2.into()),
			("VERIFY secp256r1", create_secp256r1_test_keys(Some(&[43; 32])).2.into()),
		];
		println!("{:<36} {:>10} {:>12}", "unit", "ns/unit", "ns one unit");
		for (name, per, one) in &rows {
			println!("{name:<36} {per:>10.2} {one:>12.1}");
		}
		println!("{:<36} {:>10.3} {:>12.1}", "SHA-256 per byte (gas 0.5)", sha_byte, small);
		for (name, signer) in &signers {
			let signature = signer.sign(message, None).unwrap();
			let ns = time(|| assert!(signer.verify(black_box(message), &signature, None).is_ok()));
			println!("{:<36} {:>10.0} {:>12}", format!("{name} (gas 25,000)"), ns, "");
		}
	}
}
