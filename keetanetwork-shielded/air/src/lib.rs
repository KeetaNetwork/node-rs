//! The `keeta-spend-v1` AIR (SPEC f): one Poseidon2 permutation per row on a fixed schedule of 128 rows. Fixed
//! (periodic) columns select what each row does, so nothing about the schedule is left to the prover.
//!
//! Rows: input 0 at 0..42, input 1 at 42..84, output 0 at 84..89, output 1 at 89..94, padding to 128. An input
//! block is `N1 N2 N3` (nullifier), `T1 T2` (owner tag), `I1 I2 I3` (inner), `C1 C2` (commitment), then 32
//! Merkle rows. An output block is `I1 I2 I3 C1 C2`.
//!
//! Columns: the permutation (input, the post-states of the 8 full rounds and the S-box outputs of the 20 partial
//! rounds), then `X` (16 cells reused by row: the nk and rho registers, the commitment carry, range-check bits, the
//! last row's carries), `ACC` (the running value balance by limb), `VREG` (the value limbs being range checked),
//! `R` and `H` (the leaf position, bit by bit), `REAL` (the input is not a dummy) and `PB` (the position bit).

#![no_std]

extern crate alloc;

use alloc::borrow::Cow;
use alloc::vec;
use alloc::vec::Vec;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::{
	GenericPoseidon2LinearLayersKoalaBear, KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
	KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_16_INTERNAL, KoalaBear,
};
use p3_poseidon2::GenericPoseidon2LinearLayers;

/// The AIR's name in the configuration descriptor.
pub const NAME: &str = "keeta-spend-v1";
pub const LOG_ROWS: usize = 7;
pub const ROWS: usize = 1 << LOG_ROWS;
/// With the zero-knowledge extension, which doubles the committed trace.
pub const DEGREE_BITS: usize = LOG_ROWS + 1;
pub const PUBLIC_VALUES: usize = 64;
pub const DEPTH: usize = 32;
/// The KoalaBear prime.
pub const P: u32 = 0x7f00_0001;

pub mod domain {
	pub const OWNER: u32 = 0x4b53_0101;
	pub const INNER: u32 = 0x4b53_0102;
	pub const CM: u32 = 0x4b53_0103;
	pub const NF: u32 = 0x4b53_0104;
}

/// Main trace columns.
pub mod col {
	/// The permutation's input state.
	pub const IN: usize = 0;
	/// The post-state of each of the 4 initial full rounds.
	pub const FULL_INITIAL: usize = 16;
	/// The S-box output of each partial round.
	pub const PARTIAL: usize = FULL_INITIAL + 4 * 16;
	/// The post-state of each of the 4 final full rounds; the last is the permutation's output.
	pub const FULL_FINAL: usize = PARTIAL + 20;
	pub const OUT: usize = FULL_FINAL + 3 * 16;
	pub const PERMUTATION: usize = FULL_FINAL + 4 * 16;
	pub const X: usize = PERMUTATION;
	pub const ACC: usize = X + 16;
	pub const VREG: usize = ACC + 4;
	pub const R: usize = VREG + 4;
	pub const H: usize = R + 1;
	pub const REAL: usize = H + 1;
	pub const PB: usize = REAL + 1;
	pub const WIDTH: usize = PB + 1;
}

pub const WIDTH: usize = col::WIDTH;

/// Public values (SPEC f).
pub mod pv {
	pub const ROOT: usize = 0;
	pub const NF0: usize = 8;
	pub const NF1: usize = 16;
	pub const CM0: usize = 24;
	pub const CM1: usize = 32;
	pub const AMOUNT: usize = 40;
	pub const FEE: usize = 44;
	pub const D: usize = 48;
}

/// First rows of the blocks.
pub const INPUT_ROWS: [usize; 2] = [0, 42];
pub const OUTPUT_ROWS: [usize; 2] = [84, 89];
pub const USED_ROWS: usize = 94;
/// Offsets inside an input block.
pub mod input {
	pub const N1: usize = 0;
	pub const N2: usize = 1;
	pub const N3: usize = 2;
	pub const T1: usize = 3;
	pub const T2: usize = 4;
	pub const I1: usize = 5;
	pub const I2: usize = 6;
	pub const I3: usize = 7;
	pub const C1: usize = 8;
	pub const C2: usize = 9;
	pub const M0: usize = 10;
	pub const LEN: usize = M0 + super::DEPTH;
}
/// Offsets inside an output block.
pub mod output {
	pub const I1: usize = 0;
	pub const I2: usize = 1;
	pub const I3: usize = 2;
	pub const C1: usize = 3;
	pub const C2: usize = 4;
	pub const LEN: usize = 5;
}

/// Coefficients of the last row's checks on the nullifiers and on D.
pub const NF_DIFF_COEFFS: [u32; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
pub const D_COEFFS: [u32; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

/// Fixed columns, by index.
pub mod fixed {
	/// The row starts a sponge: capacity = (DOM, LEN, 0...).
	pub const FRESH: usize = 0;
	pub const DOM: usize = 1;
	pub const LEN: usize = 2;
	/// The next row continues this row's sponge.
	pub const CHAIN: usize = 3;
	pub const HOLD_X: usize = 4;
	/// `X[0..8]` (nk) equals the rate.
	pub const EQ_NK: usize = 5;
	/// `X[8..16]` (rho) equals the rate.
	pub const EQ_RHO: usize = 6;
	/// The next row absorbs this row's digest (the owner tag).
	pub const TAG_NEXT: usize = 7;
	/// The next row is C1: it absorbs half of this row's digest, `X[0..4]` carries the other half.
	pub const PRE_C1: usize = 8;
	/// C1: the rate's limbs are `VREG`, the next row absorbs the carry.
	pub const AT_C1: usize = 9;
	/// +1 on an input's C1, -1 on an output's: the balance adds the limbs.
	pub const SIGN: usize = 10;
	/// N3: the rate is `R`, `H`, then zeros.
	pub const AT_N3: usize = 11;
	pub const HOLD_R: usize = 12;
	pub const HOLD_H: usize = 13;
	pub const NF0: usize = 14;
	pub const NF1: usize = 15;
	pub const CM0: usize = 16;
	pub const CM1: usize = 17;
	/// C2 of an input: the next row is Merkle level 0 over this row's digest.
	pub const M_FIRST: usize = 18;
	/// Merkle levels 0 to 30: the next level is over this row's compression.
	pub const M_CONT: usize = 19;
	/// Merkle level 31: its compression is the root.
	pub const ROOT: usize = 20;
	/// Merkle level 15: the low limb's last bit; the next row starts on the high limb.
	pub const RLOAD: usize = 21;
	pub const HOLD_REAL: usize = 22;
	pub const HOLD_V: usize = 23;
	/// Range check of limb k of `VREG` in `X`.
	pub const RC: usize = 24;
	pub const COUNT: usize = RC + 4;
}

/// The fixed columns, one value per row.
pub fn fixed_columns() -> Vec<Vec<KoalaBear>> {
	let mut c = vec![vec![0u32; ROWS]; fixed::COUNT];
	let mut set = |column: usize, row: usize, value: u32| c[column][row] = value;
	let neg_one = P - 1;
	for (i, &b) in INPUT_ROWS.iter().enumerate() {
		use input::*;
		for (offset, dom, len) in
			[(N1, domain::NF, 18), (T1, domain::OWNER, 16), (I1, domain::INNER, 24), (C1, domain::CM, 12)]
		{
			set(fixed::FRESH, b + offset, 1);
			set(fixed::DOM, b + offset, dom);
			set(fixed::LEN, b + offset, len);
		}
		for offset in [N1, N2, T1, I1, I2, C1] {
			set(fixed::CHAIN, b + offset, 1);
		}
		for offset in N1..I2 {
			set(fixed::HOLD_X, b + offset, 1);
		}
		set(fixed::EQ_NK, b + N1, 1);
		set(fixed::EQ_NK, b + T2, 1);
		set(fixed::EQ_RHO, b + N2, 1);
		set(fixed::EQ_RHO, b + I2, 1);
		set(fixed::TAG_NEXT, b + T2, 1);
		set(fixed::PRE_C1, b + I3, 1);
		set(fixed::AT_C1, b + C1, 1);
		set(fixed::SIGN, b + C1, 1);
		set(fixed::AT_N3, b + N3, 1);
		for offset in N3..M0 {
			set(fixed::HOLD_R, b + offset, 1);
		}
		for offset in N3..M0 + 15 {
			set(fixed::HOLD_H, b + offset, 1);
		}
		set(
			if i == 0 {
				fixed::NF0
			} else {
				fixed::NF1
			},
			b + N3,
			1,
		);
		set(fixed::M_FIRST, b + C2, 1);
		for offset in M0..M0 + DEPTH - 1 {
			set(fixed::M_CONT, b + offset, 1);
		}
		set(fixed::ROOT, b + M0 + DEPTH - 1, 1);
		set(fixed::RLOAD, b + M0 + 15, 1);
		for offset in C1..M0 + DEPTH - 1 {
			set(fixed::HOLD_REAL, b + offset, 1);
		}
		for k in 0..4 {
			set(fixed::RC + k, b + C2 + k, 1);
		}
		for offset in C1..C1 + 4 {
			set(fixed::HOLD_V, b + offset, 1);
		}
	}
	for (j, &o) in OUTPUT_ROWS.iter().enumerate() {
		use output::*;
		for (offset, dom, len) in [(I1, domain::INNER, 24), (C1, domain::CM, 12)] {
			set(fixed::FRESH, o + offset, 1);
			set(fixed::DOM, o + offset, dom);
			set(fixed::LEN, o + offset, len);
		}
		for offset in [I1, I2, C1] {
			set(fixed::CHAIN, o + offset, 1);
		}
		set(fixed::PRE_C1, o + I3, 1);
		set(fixed::AT_C1, o + C1, 1);
		set(fixed::SIGN, o + C1, neg_one);
		set(
			if j == 0 {
				fixed::CM0
			} else {
				fixed::CM1
			},
			o + C2,
			1,
		);
		for k in 0..4 {
			set(fixed::RC + k, o + C2 + k, 1);
		}
		for offset in C1..C1 + 4 {
			set(fixed::HOLD_V, o + offset, 1);
		}
	}
	c.into_iter()
		.map(|column| column.into_iter().map(KoalaBear::new).collect())
		.collect()
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SpendAir;

impl<F: Clone + From<KoalaBear>> BaseAir<F> for SpendAir {
	fn width(&self) -> usize {
		WIDTH
	}

	fn num_periodic_columns(&self) -> usize {
		fixed::COUNT
	}

	fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
		Cow::Owned(
			fixed_columns()
				.into_iter()
				.map(|column| column.into_iter().map(F::from).collect())
				.collect(),
		)
	}

	fn max_constraint_degree(&self) -> Option<usize> {
		Some(3)
	}

	fn num_public_values(&self) -> usize {
		PUBLIC_VALUES
	}
}

impl<AB: AirBuilder<F = KoalaBear>> Air<AB> for SpendAir {
	fn eval(&self, builder: &mut AB) {
		let main = builder.main();
		let local: Vec<AB::Expr> = main.current_slice().iter().map(|&v| v.into()).collect();
		let next: Vec<AB::Expr> = main.next_slice().iter().map(|&v| v.into()).collect();
		let public: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();
		let f: Vec<AB::Expr> = builder
			.periodic_values()
			.iter()
			.map(|&v| v.into())
			.collect();
		let constant = |x: u32| -> AB::Expr { AB::Expr::from(KoalaBear::new(x)) };

		eval_permutation(builder, &local);

		let input = |row: &[AB::Expr], k: usize| row[col::IN + k].clone();
		let output = |k: usize| local[col::OUT + k].clone();
		let x = |row: &[AB::Expr], k: usize| row[col::X + k].clone();
		// The Merkle compression of this row: l + r + P(l || r)[0..8] + P(l || r)[8..16].
		let jive = |k: usize| input(&local, k) + input(&local, 8 + k) + output(k) + output(8 + k);

		// Sponge capacities.
		builder.assert_zero(f[fixed::FRESH].clone() * input(&local, 8) - f[fixed::DOM].clone());
		builder.assert_zero(f[fixed::FRESH].clone() * input(&local, 9) - f[fixed::LEN].clone());
		for k in 10..16 {
			builder.assert_zero(f[fixed::FRESH].clone() * input(&local, k));
		}
		// Registers that rates must equal.
		for k in 0..8 {
			builder.assert_zero(f[fixed::EQ_NK].clone() * (x(&local, k) - input(&local, k)));
			builder.assert_zero(f[fixed::EQ_RHO].clone() * (x(&local, 8 + k) - input(&local, k)));
		}
		let r = local[col::R].clone();
		let h = local[col::H].clone();
		let pb = local[col::PB].clone();
		let real = local[col::REAL].clone();
		builder.assert_zero(f[fixed::AT_N3].clone() * (input(&local, 0) - r.clone()));
		builder.assert_zero(f[fixed::AT_N3].clone() * (input(&local, 1) - h.clone()));
		for k in 2..8 {
			builder.assert_zero(f[fixed::AT_N3].clone() * input(&local, k));
		}
		// Digests against the public values.
		for k in 0..8 {
			builder.assert_zero(
				f[fixed::NF0].clone() * (output(k) - public[pv::NF0 + k].clone())
					+ f[fixed::NF1].clone() * (output(k) - public[pv::NF1 + k].clone()),
			);
			builder.assert_zero(
				f[fixed::CM0].clone() * (output(k) - public[pv::CM0 + k].clone())
					+ f[fixed::CM1].clone() * (output(k) - public[pv::CM1 + k].clone()),
			);
			builder.assert_zero(f[fixed::ROOT].clone() * real.clone() * (jive(k) - public[pv::ROOT + k].clone()));
		}
		// Values: the limbs, a dummy input only with value 0, and the range checks.
		for k in 0..4 {
			let limb = input(&local, k);
			builder.assert_zero(f[fixed::AT_C1].clone() * (local[col::VREG + k].clone() - limb.clone()));
			builder.assert_zero(f[fixed::SIGN].clone() * (AB::Expr::ONE - real.clone()) * limb);
		}
		builder.assert_bool(real.clone());
		builder.assert_bool(pb.clone());
		let rc: AB::Expr = (0..4).map(|k| f[fixed::RC + k].clone()).sum();
		let checked: AB::Expr = (0..4)
			.map(|k| f[fixed::RC + k].clone() * local[col::VREG + k].clone())
			.sum();
		let bits: AB::Expr = (0..16).map(|i| x(&local, i) * constant(1 << i)).sum();
		builder.assert_zero(checked - rc.clone() * bits);
		for i in 0..16 {
			builder.assert_zero(rc.clone() * x(&local, i) * (AB::Expr::ONE - x(&local, i)));
		}
		// The last bit of each position limb.
		builder.assert_zero((f[fixed::RLOAD].clone() + f[fixed::ROOT].clone()) * (r.clone() - pb.clone()));

		let mut t = builder.when_transition();
		for k in 0..8 {
			t.assert_zero(f[fixed::CHAIN].clone() * (input(&next, 8 + k) - output(8 + k)));
			t.assert_zero(f[fixed::TAG_NEXT].clone() * (input(&next, k) - output(k)));
		}
		for k in 0..16 {
			t.assert_zero(f[fixed::HOLD_X].clone() * (x(&next, k) - x(&local, k)));
		}
		for k in 0..4 {
			t.assert_zero(f[fixed::PRE_C1].clone() * (input(&next, 4 + k) - output(k)));
			t.assert_zero(f[fixed::PRE_C1].clone() * (x(&next, k) - output(4 + k)));
			t.assert_zero(f[fixed::AT_C1].clone() * (input(&next, k) - x(&local, k)));
			t.assert_zero(f[fixed::AT_C1].clone() * input(&next, 4 + k));
			t.assert_zero(
				next[col::ACC + k].clone() - local[col::ACC + k].clone() - f[fixed::SIGN].clone() * input(&local, k),
			);
			t.assert_zero(f[fixed::HOLD_V].clone() * (next[col::VREG + k].clone() - local[col::VREG + k].clone()));
		}
		t.assert_zero(f[fixed::HOLD_R].clone() * (next[col::R].clone() - r.clone()));
		t.assert_zero(f[fixed::HOLD_H].clone() * (next[col::H].clone() - h.clone()));
		t.assert_zero(f[fixed::HOLD_REAL].clone() * (next[col::REAL].clone() - real));
		t.assert_zero(f[fixed::RLOAD].clone() * (next[col::R].clone() - h));
		t.assert_zero(
			(f[fixed::M_CONT].clone() - f[fixed::RLOAD].clone()) * (r - next[col::R].clone() * constant(2) - pb),
		);
		// Merkle levels: the next row is (node, sibling), or (sibling, node) when its position bit is 1.
		let next_pb = next[col::PB].clone();
		for k in 0..8 {
			let left = AB::Expr::ONE - next_pb.clone();
			t.assert_zero(
				f[fixed::M_FIRST].clone()
					* (left.clone() * (input(&next, k) - output(k))
						+ next_pb.clone() * (input(&next, 8 + k) - output(k))),
			);
			t.assert_zero(
				f[fixed::M_CONT].clone()
					* (left * (input(&next, k) - jive(k)) + next_pb.clone() * (input(&next, 8 + k) - jive(k))),
			);
		}

		let mut first = builder.when_first_row();
		for k in 0..4 {
			first.assert_zero(local[col::ACC + k].clone());
		}

		// The value balance as integers: sum(inputs) = sum(outputs) + amount + fee. Each limb difference is
		// small, so carries c in [-4, 3] (three bits each in X[0..9]) settle it exactly.
		let mut last = builder.when_last_row();
		let carry = |c: usize| {
			x(&local, 3 * c) + x(&local, 3 * c + 1) * constant(2) + x(&local, 3 * c + 2) * constant(4) - constant(4)
		};
		let diff =
			|k: usize| local[col::ACC + k].clone() - public[pv::AMOUNT + k].clone() - public[pv::FEE + k].clone();
		for i in 0..9 {
			last.assert_bool(x(&local, i));
		}
		last.assert_zero(diff(0) - carry(0) * constant(1 << 16));
		last.assert_zero(diff(1) + carry(0) - carry(1) * constant(1 << 16));
		last.assert_zero(diff(2) + carry(1) - carry(2) * constant(1 << 16));
		last.assert_zero(diff(3) + carry(2));
		// Distinct nullifiers: X[9] inverts a combination of their difference.
		let nf_diff: AB::Expr = (0..8)
			.map(|k| (public[pv::NF0 + k].clone() - public[pv::NF1 + k].clone()) * constant(NF_DIFF_COEFFS[k]))
			.sum();
		last.assert_one(x(&local, 9) * nf_diff);
		// D takes part in a constraint too.
		let d: AB::Expr = (0..16)
			.map(|k| public[pv::D + k].clone() * constant(D_COEFFS[k]))
			.sum();
		last.assert_eq(x(&local, 10), d);
	}
}

fn eval_permutation<AB: AirBuilder<F = KoalaBear>>(builder: &mut AB, local: &[AB::Expr]) {
	let mut state: [AB::Expr; 16] = core::array::from_fn(|i| local[col::IN + i].clone());
	GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut state);
	let mut column = col::FULL_INITIAL;
	for constants in KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL.iter() {
		full_round(builder, &mut state, constants, &local[column..column + 16]);
		column += 16;
	}
	for constant in KOALABEAR_POSEIDON2_RC_16_INTERNAL {
		state[0] += AB::Expr::from(constant);
		state[0] = state[0].cube();
		builder.assert_eq(state[0].clone(), local[column].clone());
		state[0] = local[column].clone();
		GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut state);
		column += 1;
	}
	for constants in KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL.iter() {
		full_round(builder, &mut state, constants, &local[column..column + 16]);
		column += 16;
	}
	debug_assert_eq!(column, col::PERMUTATION);
}

fn full_round<AB: AirBuilder<F = KoalaBear>>(
	builder: &mut AB,
	state: &mut [AB::Expr; 16],
	constants: &[KoalaBear; 16],
	post: &[AB::Expr],
) {
	for (value, constant) in state.iter_mut().zip(constants) {
		*value += AB::Expr::from(*constant);
		*value = value.cube();
	}
	GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(state);
	for (value, post) in state.iter_mut().zip(post) {
		builder.assert_eq(value.clone(), post.clone());
		*value = post.clone();
	}
}

/// The permutation's trace cells for one input state: the 164 cells of `col::IN..col::PERMUTATION`.
pub fn permutation_row(input: [KoalaBear; 16]) -> Vec<KoalaBear> {
	let mut row = Vec::with_capacity(col::PERMUTATION);
	row.extend_from_slice(&input);
	let mut state = input;
	GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut state);
	let full = |state: &mut [KoalaBear; 16], row: &mut Vec<KoalaBear>, constants: &[KoalaBear; 16]| {
		for (value, constant) in state.iter_mut().zip(constants) {
			*value = (*value + *constant).cube();
		}
		GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(state);
		row.extend_from_slice(state);
	};
	for constants in KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL.iter() {
		full(&mut state, &mut row, constants);
	}
	for constant in KOALABEAR_POSEIDON2_RC_16_INTERNAL {
		state[0] = (state[0] + constant).cube();
		row.push(state[0]);
		GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut state);
	}
	for constants in KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL.iter() {
		full(&mut state, &mut row, constants);
	}
	row
}
