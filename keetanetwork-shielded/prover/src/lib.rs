//! Witness generation and proving of `keeta-spend-v1` (SPEC f, j). The witness never leaves this process; the
//! caller drops it after each job.

#![forbid(unsafe_code)]

use keetanetwork_shielded_air::{
	self as air, DEPTH, INPUT_ROWS, OUTPUT_ROWS, PUBLIC_VALUES, ROWS, SpendAir, WIDTH, col, domain, fixed, input,
	output,
};
use keetanetwork_shielded_core::encode::{is_canonical, limbs_u32, limbs_u64};
use keetanetwork_shielded_core::{Digest, abi, note, poseidon2};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;
use zeroize::Zeroize;

pub use keetanetwork_shielded_verifier::{CONFIG_HASH, Config, VerifyError, check, config, verify_spend};

#[cfg(feature = "cli")]
pub mod json;
#[cfg(test)]
mod tests;

type Val = KoalaBear;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputWitness {
	pub value: u64,
	pub ask: Digest,
	pub nk: Digest,
	pub rseed: [u8; 32],
	pub position: u32,
	pub path: [Digest; DEPTH],
}

impl Drop for InputWitness {
	fn drop(&mut self) {
		self.value.zeroize();
		self.ask.zeroize();
		self.nk.zeroize();
		self.rseed.zeroize();
		self.position.zeroize();
		self.path.iter_mut().for_each(Zeroize::zeroize);
	}
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputWitness {
	pub value: u64,
	pub owner_tag: Digest,
	pub rseed: [u8; 32],
}

impl Drop for OutputWitness {
	fn drop(&mut self) {
		self.value.zeroize();
		self.owner_tag.zeroize();
		self.rseed.zeroize();
	}
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendWitness {
	pub inputs: [InputWitness; 2],
	pub outputs: [OutputWitness; 2],
	pub amount: u64,
	pub fee: u64,
	pub d: [u8; 32],
	pub root: Digest,
}

impl Drop for SpendWitness {
	fn drop(&mut self) {
		self.amount.zeroize();
		self.fee.zeroize();
		self.d.zeroize();
		self.root.zeroize();
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProveError {
	/// A digest of the witness holds an element of p or more.
	NonCanonical,
	/// Inputs do not equal outputs plus amount plus fee.
	Unbalanced,
	/// Both inputs have one nullifier (or nullifiers the circuit cannot tell apart).
	SameNullifier,
	/// This input has a value but its path does not lead to the root.
	NotInTree(usize),
	/// The trace breaks a constraint; a bug if the checks above passed.
	Constraints,
	/// Plonky3 refused to prove.
	Prover,
}

impl core::fmt::Display for ProveError {
	fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
		match self {
			Self::NonCanonical => f.write_str("a witness element is not canonical"),
			Self::Unbalanced => f.write_str("inputs do not equal outputs plus amount plus fee"),
			Self::SameNullifier => f.write_str("both inputs have the same nullifier"),
			Self::NotInTree(i) => write!(f, "input {i} is not in the tree under this root"),
			Self::Constraints => f.write_str("the trace breaks a constraint"),
			Self::Prover => f.write_str("the prover failed"),
		}
	}
}

impl std::error::Error for ProveError {}

/// What an input contributes, computed from its witness.
pub(crate) struct InputNote {
	pub(crate) owner_tag: Digest,
	pub(crate) rho: Digest,
	pub(crate) rcm: Digest,
	pub(crate) cm: Digest,
	pub(crate) nf: Digest,
}

impl Drop for InputNote {
	fn drop(&mut self) {
		for digest in [&mut self.owner_tag, &mut self.rho, &mut self.rcm, &mut self.cm, &mut self.nf] {
			digest.zeroize();
		}
	}
}

pub(crate) fn input_note(w: &InputWitness) -> InputNote {
	let owner_tag = note::owner_tag(&w.ask, &w.nk);
	let rho = note::rho(&w.rseed);
	let rcm = note::rcm(&w.rseed);
	let inner = note::inner(&owner_tag, &rho, &rcm);
	InputNote {
		owner_tag,
		rho,
		rcm,
		cm: note::commit_inner(w.value, &inner),
		nf: note::nullifier(&w.nk, &rho, w.position),
	}
}

/// The root that the path of `w` leads to from `leaf`.
pub fn path_root(leaf: &Digest, position: u32, path: &[Digest; DEPTH]) -> Digest {
	let mut node = *leaf;
	for (k, sibling) in path.iter().enumerate() {
		node = if (position >> k) & 1 == 1 {
			poseidon2::compress(sibling, &node)
		} else {
			poseidon2::compress(&node, sibling)
		};
	}
	node
}

fn check_witness(w: &SpendWitness) -> Result<[InputNote; 2], ProveError> {
	let digests = w
		.inputs
		.iter()
		.flat_map(|i| [&i.ask, &i.nk].into_iter().chain(i.path.iter()))
		.chain(w.outputs.iter().map(|o| &o.owner_tag))
		.chain([&w.root]);
	if digests.flatten().any(|&x| !is_canonical(x)) {
		return Err(ProveError::NonCanonical);
	}
	let spent = u128::from(w.inputs[0].value) + u128::from(w.inputs[1].value);
	let made =
		u128::from(w.outputs[0].value) + u128::from(w.outputs[1].value) + u128::from(w.amount) + u128::from(w.fee);
	if spent != made {
		return Err(ProveError::Unbalanced);
	}
	let notes = [input_note(&w.inputs[0]), input_note(&w.inputs[1])];
	if nf_difference(&notes[0].nf, &notes[1].nf).is_zero() {
		return Err(ProveError::SameNullifier);
	}
	for (i, (input, note)) in w.inputs.iter().zip(&notes).enumerate() {
		if input.value != 0 && path_root(&note.cm, input.position, &input.path) != w.root {
			return Err(ProveError::NotInTree(i));
		}
	}
	Ok(notes)
}

fn nf_difference(nf0: &Digest, nf1: &Digest) -> Val {
	(0..8)
		.map(|k| (Val::new(nf0[k]) - Val::new(nf1[k])) * Val::new(air::NF_DIFF_COEFFS[k]))
		.sum()
}

/// The public values of this witness (SPEC f).
pub fn public_values(w: &SpendWitness) -> Result<[u32; PUBLIC_VALUES], ProveError> {
	let notes = check_witness(w)?;
	Ok(public_values_of(w, &notes))
}

pub(crate) fn public_values_of(w: &SpendWitness, notes: &[InputNote; 2]) -> [u32; PUBLIC_VALUES] {
	let cm = |o: &OutputWitness| note::commit(o.value, &o.owner_tag, &o.rseed).cm;
	abi::public_values(
		&w.root,
		&notes[0].nf,
		&notes[1].nf,
		&cm(&w.outputs[0]),
		&cm(&w.outputs[1]),
		w.amount,
		w.fee,
		&w.d,
	)
}

/// The execution trace, row by row. It holds ask and nk, so it is zeroed when dropped; once handed to Plonky3 as a
/// matrix, the WASM build's allocator zeroes it and the buffers derived from it as they are freed.
pub(crate) struct Trace {
	cells: Vec<Val>,
}

impl Drop for Trace {
	fn drop(&mut self) {
		self.cells.fill(Val::ZERO);
		core::hint::black_box(&self.cells);
	}
}

impl Trace {
	fn new() -> Self {
		Self { cells: vec![Val::ZERO; ROWS * WIDTH] }
	}

	pub(crate) fn get(&self, row: usize, column: usize) -> Val {
		self.cells[row * WIDTH + column]
	}

	pub(crate) fn set(&mut self, row: usize, column: usize, value: Val) {
		self.cells[row * WIDTH + column] = value;
	}

	fn set_u32(&mut self, row: usize, column: usize, values: &[u32]) {
		for (k, &v) in values.iter().enumerate() {
			self.set(row, column + k, Val::new(v));
		}
	}

	/// Fill a row's permutation cells from its input state; returns the output state.
	fn permute(&mut self, row: usize, state: [u32; 16]) -> [u32; 16] {
		let cells = air::permutation_row(state.map(Val::new));
		self.cells[row * WIDTH..row * WIDTH + cells.len()].copy_from_slice(&cells);
		core::array::from_fn(|k| self.get(row, col::OUT + k).as_canonical_u32())
	}

	pub(crate) fn matrix(mut self) -> RowMajorMatrix<Val> {
		RowMajorMatrix::new(core::mem::take(&mut self.cells), WIDTH)
	}
}

fn fresh(rate: [u32; 8], dom: u32, len: u32) -> [u32; 16] {
	let mut s = [0u32; 16];
	s[..8].copy_from_slice(&rate);
	s[8] = dom;
	s[9] = len;
	s
}

fn chain(rate: [u32; 8], previous: &[u32; 16]) -> [u32; 16] {
	let mut s = *previous;
	s[..8].copy_from_slice(&rate);
	s
}

fn first8(s: &[u32; 16]) -> [u32; 8] {
	core::array::from_fn(|k| s[k])
}

fn bits16(limb: u32) -> [u32; 16] {
	core::array::from_fn(|i| (limb >> i) & 1)
}

/// The commitment rows of a note (C1 and C2 at `row`, `row + 1`) after its inner hash's last row.
fn commitment_rows(t: &mut Trace, row: usize, limbs: [u32; 4], inner_out: &[u32; 16]) -> [u32; 16] {
	let mut rate = [0u32; 8];
	rate[..4].copy_from_slice(&limbs);
	rate[4..].copy_from_slice(&inner_out[..4]);
	let c1 = t.permute(row, fresh(rate, domain::CM, 12));
	t.set_u32(row, col::X, &inner_out[4..8]);
	let mut rate = [0u32; 8];
	rate[..4].copy_from_slice(&inner_out[4..8]);
	t.permute(row + 1, chain(rate, &c1))
}

/// Range-check rows of four limbs, from `row`, with `VREG` held from the C1 row before them.
fn range_rows(t: &mut Trace, row: usize, limbs: [u32; 4]) {
	for r in row - 1..row + 4 {
		t.set_u32(r, col::VREG, &limbs);
	}
	for (k, &limb) in limbs.iter().enumerate() {
		t.set_u32(row + k, col::X, &bits16(limb));
	}
}

pub(crate) fn input_rows(t: &mut Trace, b: usize, w: &InputWitness, n: &InputNote) {
	input_rows_with_limbs(t, b, w, n, limbs_u64(w.value));
}

pub(crate) fn input_rows_with_limbs(t: &mut Trace, b: usize, w: &InputWitness, n: &InputNote, limbs: [u32; 4]) {
	use input::*;
	let [lo, hi] = limbs_u32(w.position);
	let n1 = t.permute(b + N1, fresh(w.nk, domain::NF, 18));
	let n2 = t.permute(b + N2, chain(n.rho, &n1));
	t.permute(b + N3, chain([lo, hi, 0, 0, 0, 0, 0, 0], &n2));
	for r in b + N1..=b + I2 {
		t.set_u32(r, col::X, &w.nk);
		t.set_u32(r, col::X + 8, &n.rho);
	}
	let t1 = t.permute(b + T1, fresh(w.ask, domain::OWNER, 16));
	let t2 = t.permute(b + T2, chain(w.nk, &t1));
	debug_assert_eq!(first8(&t2), n.owner_tag);
	let i1 = t.permute(b + I1, fresh(first8(&t2), domain::INNER, 24));
	let i2 = t.permute(b + I2, chain(n.rho, &i1));
	let i3 = t.permute(b + I3, chain(n.rcm, &i2));
	let c2 = commitment_rows(t, b + C1, limbs, &i3);
	range_rows(t, b + C2, limbs);

	let real = Val::from_bool(limbs != [0; 4]);
	for r in b + C1..b + LEN {
		t.set(r, col::REAL, real);
	}
	for r in b + N3..b + M0 + 16 {
		t.set(r, col::H, Val::new(hi));
	}
	for r in b + N3..b + M0 {
		t.set(r, col::R, Val::new(lo));
	}
	let mut node = first8(&c2);
	for (k, sibling) in w.path.iter().enumerate() {
		let row = b + M0 + k;
		let bit = (w.position >> k) & 1;
		let limb = if k < 16 {
			lo
		} else {
			hi
		};
		t.set(row, col::R, Val::new(limb >> (k % 16)));
		t.set(row, col::PB, Val::new(bit));
		let mut state = [0u32; 16];
		let (l, r) = if bit == 1 {
			(sibling, &node)
		} else {
			(&node, sibling)
		};
		state[..8].copy_from_slice(l);
		state[8..].copy_from_slice(r);
		let out = t.permute(row, state);
		node = core::array::from_fn(|i| {
			(Val::new(state[i]) + Val::new(state[8 + i]) + Val::new(out[i]) + Val::new(out[8 + i])).as_canonical_u32()
		});
	}
}

fn output_rows(t: &mut Trace, o: usize, w: &OutputWitness) {
	output_rows_with_limbs(t, o, w, limbs_u64(w.value));
}

/// Output rows for these value limbs; returns the output's commitment.
pub(crate) fn output_rows_with_limbs(t: &mut Trace, o: usize, w: &OutputWitness, limbs: [u32; 4]) -> Digest {
	use output::*;
	let rho = note::rho(&w.rseed);
	let rcm = note::rcm(&w.rseed);
	let i1 = t.permute(o + I1, fresh(w.owner_tag, domain::INNER, 24));
	let i2 = t.permute(o + I2, chain(rho, &i1));
	let i3 = t.permute(o + I3, chain(rcm, &i2));
	let c2 = commitment_rows(t, o + C1, limbs, &i3);
	t.set(o + C1, col::REAL, Val::ONE);
	range_rows(t, o + C2, limbs);
	first8(&c2)
}

/// The trace of a checked witness, and its public values.
pub(crate) fn build_trace(w: &SpendWitness) -> Result<(Trace, [u32; PUBLIC_VALUES]), ProveError> {
	let notes = check_witness(w)?;
	let pv = public_values_of(w, &notes);
	Ok((trace_of(w, &notes, &pv), pv))
}

/// The trace of a witness, checked or not.
pub(crate) fn trace_of(w: &SpendWitness, notes: &[InputNote; 2], pv: &[u32; PUBLIC_VALUES]) -> Trace {
	let mut t = Trace::new();
	for i in 0..2 {
		input_rows(&mut t, INPUT_ROWS[i], &w.inputs[i], &notes[i]);
	}
	for (&row, output) in OUTPUT_ROWS.iter().zip(&w.outputs) {
		output_rows(&mut t, row, output);
	}
	pad_rows(&mut t);
	fill_balance(&mut t, pv);
	t
}

pub(crate) fn pad_rows(t: &mut Trace) {
	for row in air::USED_ROWS..ROWS {
		t.permute(row, [0; 16]);
	}
}

/// `ACC` row by row, and the last row's carries, nullifier inverse and D combination.
pub(crate) fn fill_balance(t: &mut Trace, pv: &[u32; PUBLIC_VALUES]) {
	let columns = air::fixed_columns();
	for (row, &sign) in columns[fixed::SIGN].iter().enumerate().take(ROWS - 1) {
		for k in 0..4 {
			let next = t.get(row, col::ACC + k) + sign * t.get(row, col::IN + k);
			t.set(row + 1, col::ACC + k, next);
		}
	}
	let last = ROWS - 1;
	let signed = |v: Val| -> i64 {
		let v = v.as_canonical_u32();
		if v > air::P / 2 {
			i64::from(v) - i64::from(air::P)
		} else {
			i64::from(v)
		}
	};
	let mut carry = 0i64;
	for k in 0..3 {
		let diff =
			signed(t.get(last, col::ACC + k)) - i64::from(pv[air::pv::AMOUNT + k]) - i64::from(pv[air::pv::FEE + k]);
		carry = (diff + carry).div_euclid(1 << 16);
		let bits = (carry + 4).clamp(0, 7) as u32;
		for i in 0..3 {
			t.set(last, col::X + 3 * k + i, Val::new((bits >> i) & 1));
		}
	}
	let nf0: Digest = core::array::from_fn(|k| pv[air::pv::NF0 + k]);
	let nf1: Digest = core::array::from_fn(|k| pv[air::pv::NF1 + k]);
	t.set(last, col::X + 9, nf_difference(&nf0, &nf1).try_inverse().unwrap_or(Val::ZERO));
	let d: Val = (0..16)
		.map(|k| Val::new(pv[air::pv::D + k]) * Val::new(air::D_COEFFS[k]))
		.sum();
	t.set(last, col::X + 10, d);
}

/// Whether the trace meets every constraint of the AIR.
pub(crate) fn satisfies(trace: &RowMajorMatrix<Val>, pv: &[u32; PUBLIC_VALUES]) -> bool {
	let public: Vec<Val> = pv.iter().map(|&x| Val::new(x)).collect();
	p3_air::check_all_constraints(&SpendAir, trace, &public, Some(1)).is_ok()
}

/// Prove a trace as it is, with no check of its constraints first.
pub(crate) fn prove_trace(
	trace: RowMajorMatrix<Val>,
	pv: &[u32; PUBLIC_VALUES],
	rng_seed: [u8; 32],
	mmcs_seed: [u8; 32],
) -> Result<Vec<u8>, ProveError> {
	let public: Vec<Val> = pv.iter().map(|&x| Val::new(x)).collect();
	let proof =
		p3_uni_stark::prove(&config(rng_seed, mmcs_seed), &SpendAir, trace, &public).map_err(|_| ProveError::Prover)?;
	postcard::to_allocvec(&proof).map_err(|_| ProveError::Prover)
}

/// Prove a spend. `rng_seed` and `mmcs_seed` are 32 fresh random bytes each (SPEC a), never derived from keys,
/// notes or time. Returns the proof (postcard) and its public values.
pub fn prove_spend(
	w: &SpendWitness,
	rng_seed: [u8; 32],
	mmcs_seed: [u8; 32],
) -> Result<(Vec<u8>, [u32; PUBLIC_VALUES]), ProveError> {
	let (trace, pv) = build_trace(w)?;
	let trace = trace.matrix();
	if !satisfies(&trace, &pv) {
		return Err(ProveError::Constraints);
	}
	Ok((prove_trace(trace, &pv, rng_seed, mmcs_seed)?, pv))
}
