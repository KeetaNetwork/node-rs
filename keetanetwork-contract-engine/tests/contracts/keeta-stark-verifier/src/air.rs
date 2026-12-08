//! The stand-in AIR the Phase 2 verifier checks, until the spend circuit
//! replaces it: shaped like the spend circuit's budget (220 columns, 128
//! rows, degree 3, 64 public values) so proofs have its size and cost.
//!
//! Columns 0 to 163 hold one Poseidon2 permutation per row (Plonky3's
//! default KoalaBear width-16 constants), columns 164 to 219 a chain
//! `c[k + 1] = c[k]^3 + k` from column 163, and the first row's first 64
//! columns equal the public values. The generator (`gen`) shares this file.

use alloc::vec::Vec;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::{
	GenericPoseidon2LinearLayersKoalaBear, KoalaBear, KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
	KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_16_INTERNAL,
};
use p3_poseidon2::GenericPoseidon2LinearLayers;

/// Columns of the Poseidon2 permutation.
pub const P2_COLUMNS: usize = 16 + 4 * 16 + 20 + 4 * 16;
/// Every column.
pub const WIDTH: usize = 220;
/// Public values.
pub const PUBLIC_VALUES: usize = 64;
/// Rows: 2^7, so 2^8 once the zero-knowledge padding doubles them.
pub const LOG_ROWS: usize = 7;

pub struct StandInAir;

impl<F> BaseAir<F> for StandInAir {
	fn width(&self) -> usize {
		WIDTH
	}

	fn main_next_row_columns(&self) -> Vec<usize> {
		Vec::new()
	}

	fn max_constraint_degree(&self) -> Option<usize> {
		Some(3)
	}

	fn num_public_values(&self) -> usize {
		PUBLIC_VALUES
	}
}

impl<AB: AirBuilder<F = KoalaBear>> Air<AB> for StandInAir {
	fn eval(&self, builder: &mut AB) {
		let main = builder.main();
		let local: Vec<AB::Var> = main.current_slice().to_vec();
		let public: Vec<AB::PublicVar> = builder.public_values().to_vec();

		let mut state: [AB::Expr; 16] = core::array::from_fn(|i| local[i].into());
		GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut state);
		let mut column = 16;
		for constants in KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL.iter() {
			full_round(builder, &mut state, constants, &local[column..column + 16]);
			column += 16;
		}
		for constant in KOALABEAR_POSEIDON2_RC_16_INTERNAL {
			state[0] += AB::Expr::from(constant);
			state[0] = state[0].cube();
			builder.assert_eq(state[0].clone(), local[column]);
			state[0] = local[column].into();
			GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut state);
			column += 1;
		}
		for constants in KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL.iter() {
			full_round(builder, &mut state, constants, &local[column..column + 16]);
			column += 16;
		}

		for k in P2_COLUMNS - 1..WIDTH - 1 {
			let x: AB::Expr = local[k].into();
			builder.assert_eq(local[k + 1], x.cube() + AB::Expr::from_usize(k));
		}
		for (value, public) in local.iter().zip(public) {
			builder.when_first_row().assert_eq(*value, public);
		}
	}
}

fn full_round<AB: AirBuilder<F = KoalaBear>>(
	builder: &mut AB,
	state: &mut [AB::Expr; 16],
	constants: &[KoalaBear; 16],
	post: &[AB::Var],
) {
	for (value, constant) in state.iter_mut().zip(constants) {
		*value += AB::Expr::from(*constant);
		*value = value.cube();
	}
	GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(state);
	for (value, post) in state.iter_mut().zip(post) {
		builder.assert_eq(value.clone(), *post);
		*value = (*post).into();
	}
}
