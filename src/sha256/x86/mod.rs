//! x86-64 kernels: SHA-NI (1-4 streams) and AVX-512 (zmm, ymm, xmm; one or
//! two interleaved states).
//!
//! The `zmm16`, `ymm8` and `xmm4` modules are the public SoA level: safe
//! `#[target_feature]` functions over `[V; 8]` state / `[V; 16]` message
//! words, meant to be inlined into fused kernels (see [`zmm16`]).
//!
//! # Safety
//! Every public function in these modules is a safe `#[target_feature]`
//! function: calling it from a function that enables the same features
//! needs no `unsafe`; calling it from anywhere else is `unsafe` and requires
//! that the CPU supports those features (check [`super::Kernel::is_supported`]
//! or [`super::cpu_features`]). Nothing else is required.
#![allow(clippy::missing_safety_doc)]

pub mod shani;
pub(crate) mod simd;
pub mod xmm4;
pub mod ymm8;
pub mod zmm16;

use super::{Cv, Jobs, Kernel};

/// # Safety
/// The CPU must support `kernel` (see [`Kernel::is_supported`]).
#[inline]
pub(crate) unsafe fn run_kernel(kernel: Kernel, jobs: &Jobs<'_>, start: usize, out: &mut [Cv]) {
    // SAFETY: the caller guarantees the target features of the selected
    // driver are available.
    unsafe {
        match kernel {
            Kernel::Scalar => super::scalar::batch(jobs, start, out),
            Kernel::ShaNi1 => shani::batch::<1>(jobs, start, out),
            Kernel::ShaNi2 => shani::batch_vl::<2>(jobs, start, out),
            Kernel::ShaNi3 => shani::batch_vl::<3>(jobs, start, out),
            Kernel::ShaNi4 => shani::batch_vl::<4>(jobs, start, out),
            Kernel::Zmm16 => zmm16::batch::<1, false>(jobs, start, out),
            Kernel::Zmm32 => zmm16::batch::<2, false>(jobs, start, out),
            Kernel::Zmm16Pre => zmm16::batch::<1, true>(jobs, start, out),
            Kernel::Ymm8 => ymm8::batch::<1, false>(jobs, start, out),
            Kernel::Ymm16 => ymm8::batch::<2, false>(jobs, start, out),
            Kernel::Xmm4 => xmm4::batch::<1, false>(jobs, start, out),
        }
    }
}
