//! Field arithmetic the embedder may compute (`external-ops`): an on-chain verifier hands it to its host's
//! native field functions. The embedder recognizes the types by their `TypeId`s and may decline any call,
//! and then the caller computes the result itself. The field elements are the same either way.

use alloc::vec::Vec;
use core::any::TypeId;

use crate::{ExtensionField, Field, Powers};

/// `out[0] = sum a[i] * b[i]`, `a` in the extension and `b` in the base field.
pub const DOT_BASE: u8 = 1;
/// `out[0] = sum a[i] * b[i]`, in the extension.
pub const DOT: u8 = 2;
/// `out[i] = a[i] * b[i]`, `a` in the extension and `b` in the base field.
pub const MUL_BASE: u8 = 3;
/// `out[i] = a[i] * b[0]`, in the extension.
pub const SCALE: u8 = 4;
/// `out[i] = 1 / a[i]` in the field `ext` names (none of them zero); `b` is unused.
pub const INVERSE: u8 = 5;

unsafe extern "Rust" {
    /// Computes `op` over `n` elements and returns true, or returns false to leave it to the caller. The
    /// pointers hold elements of the types `base` and `ext` name, as many as `op` reads or writes; `out`
    /// overlaps neither input.
    fn p3_field_external_op(
        op: u8,
        base: TypeId,
        ext: TypeId,
        out: *mut u8,
        a: *const u8,
        b: *const u8,
        n: usize,
    ) -> bool;
}

fn call<F: Field, EF: Field>(op: u8, out: *mut EF, a: *const EF, b: *const u8, n: usize) -> bool {
    // SAFETY: the callers pass live slices of the lengths `op` reads and writes, as the hook requires.
    unsafe {
        p3_field_external_op(
            op,
            TypeId::of::<F>(),
            TypeId::of::<EF>(),
            out.cast(),
            a.cast(),
            b,
            n,
        )
    }
}

/// `sum a[i] * b[i]`, or `None` if the embedder declines.
pub fn dot_base<F: Field, EF: ExtensionField<F>>(a: &[EF], b: &[F]) -> Option<EF> {
    assert_eq!(a.len(), b.len());
    let mut out = EF::ZERO;
    call::<F, EF>(
        DOT_BASE,
        &raw mut out,
        a.as_ptr(),
        b.as_ptr().cast(),
        a.len(),
    )
    .then_some(out)
}

/// `sum a[i] * b[i]`, or `None` if the embedder declines.
pub fn dot<F: Field, EF: ExtensionField<F>>(a: &[EF], b: &[EF]) -> Option<EF> {
    assert_eq!(a.len(), b.len());
    let mut out = EF::ZERO;
    call::<F, EF>(DOT, &raw mut out, a.as_ptr(), b.as_ptr().cast(), a.len()).then_some(out)
}

/// `a[i] * b[i]` for each `i`, or `None` if the embedder declines.
pub fn mul_base<F: Field, EF: ExtensionField<F>>(a: &[EF], b: &[F]) -> Option<Vec<EF>> {
    assert_eq!(a.len(), b.len());
    let mut out = EF::zero_vec(a.len());
    call::<F, EF>(
        MUL_BASE,
        out.as_mut_ptr(),
        a.as_ptr(),
        b.as_ptr().cast(),
        a.len(),
    )
    .then_some(out)
}

/// `out[i] = a[i] * s` for each `i`, or false if the embedder declines.
pub fn scale_into<F: Field, EF: ExtensionField<F>>(a: &[EF], s: EF, out: &mut [EF]) -> bool {
    assert_eq!(a.len(), out.len());
    call::<F, EF>(
        SCALE,
        out.as_mut_ptr(),
        a.as_ptr(),
        (&raw const s).cast(),
        a.len(),
    )
}

/// The inverse of each element of `x` into `out`, or false if the embedder declines.
pub(crate) fn batch_inverse<F: Field>(x: &[F], out: &mut [F]) -> bool {
    assert_eq!(x.len(), out.len());
    !x.is_empty()
        && call::<F, F>(
            INVERSE,
            out.as_mut_ptr(),
            x.as_ptr(),
            core::ptr::null(),
            x.len(),
        )
}

/// The first `n` powers, each block of them the block before times a power of the base, or `None` if
/// the embedder declines the first block.
pub(crate) fn powers<F: Field>(powers: &Powers<F>, n: usize) -> Option<Vec<F>> {
    if n < 16 {
        return None;
    }
    let mut out = F::zero_vec(n);
    out[0] = powers.current;
    let mut step = powers.base;
    let mut done = 1;
    while done < n {
        let block = done.min(n - done);
        let (head, tail) = out.split_at_mut(done);
        if !scale_into::<F, F>(&head[..block], step, &mut tail[..block]) {
            if done == 1 {
                return None;
            }
            for i in 0..block {
                tail[i] = head[i] * step;
            }
        }
        done += block;
        step = step.square();
    }
    Some(out)
}
