// Copyright (C) 2026 Category Labs, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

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
            Kernel::ShaNi2 => shani_streams::<2>(jobs, start, out),
            Kernel::ShaNi3 => shani_streams::<3>(jobs, start, out),
            Kernel::ShaNi4 => shani_streams::<4>(jobs, start, out),
            Kernel::Zmm16 => zmm16::batch::<1, false>(jobs, start, out),
            Kernel::Zmm32 => zmm16::batch::<2, false>(jobs, start, out),
            Kernel::Zmm16Pre => zmm16::batch::<1, true>(jobs, start, out),
            Kernel::Ymm8 => ymm8::batch::<1, false>(jobs, start, out),
            Kernel::Ymm16 => ymm8::batch::<2, false>(jobs, start, out),
            Kernel::Xmm4 => xmm4::batch::<1, false>(jobs, start, out),
        }
    }
}

/// SHA-NI with `S` interleaved streams. The AVX-512VL build spills less but
/// emits EVEX instructions, so CPUs with SHA-NI and no AVX-512 (Zen 1-3,
/// Intel hybrid client cores) run the plain build.
///
/// # Safety
/// The CPU must support SHA-NI and SSE4.1 ([`Kernel::is_supported`]).
#[inline]
unsafe fn shani_streams<const S: usize>(jobs: &Jobs<'_>, start: usize, out: &mut [Cv]) {
    let f = super::cpu_features();
    // SAFETY: the caller guarantees SHA-NI and SSE4.1; AVX-512F/VL are
    // checked here.
    unsafe {
        if f.avx512f && f.avx512vl {
            shani::batch_vl::<S>(jobs, start, out)
        } else {
            shani::batch::<S>(jobs, start, out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::{Block, BlockSchedule, BlockSrc, CvIn, cpu_features, scalar};

    /// Both SHA-NI multi-stream builds against the scalar kernel. The plain
    /// build only runs in production on CPUs without AVX-512, so it would
    /// otherwise go untested on AVX-512 hosts.
    #[test]
    fn shani_builds_match_scalar() {
        let f = cpu_features();
        if !f.sha {
            return;
        }
        let vl = f.avx512f && f.avx512vl;
        let mut x = 0x0123_4567_89ab_cdefu64;
        let mut word = || {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (x >> 32) as u32
        };
        let cvs: Vec<Cv> = (0..4).map(|_| core::array::from_fn(|_| word())).collect();
        let b0: Vec<Block> = (0..4).map(|_| core::array::from_fn(|_| word())).collect();
        let b2: Vec<Block> = (0..4).map(|_| core::array::from_fn(|_| word())).collect();
        let sched = BlockSchedule::new(&core::array::from_fn(|_| word()));
        let srcs = [
            BlockSrc::PerJob(&b0),
            BlockSrc::Shared(&sched),
            BlockSrc::PerJob(&b2),
        ];
        for cv in [CvIn::PerJob(&cvs), CvIn::Shared(&cvs[1])] {
            let jobs = Jobs { cv, blocks: &srcs };
            let mut want = [[0u32; 8]; 4];
            for j in 0..4 {
                scalar::batch(&jobs, j, &mut want[j..j + 1]);
            }
            macro_rules! check {
                ($s:literal) => {
                    for n in 1..=$s {
                        let mut out = [[0u32; 8]; 4];
                        // SAFETY: SHA-NI and SSE4.1 checked above.
                        unsafe { shani::batch::<$s>(&jobs, 4 - n, &mut out[..n]) };
                        assert_eq!(out[..n], want[4 - n..], "plain x{} n={n}", $s);
                        if vl {
                            let mut out = [[0u32; 8]; 4];
                            // SAFETY: AVX-512F/VL checked as well.
                            unsafe { shani::batch_vl::<$s>(&jobs, 4 - n, &mut out[..n]) };
                            assert_eq!(out[..n], want[4 - n..], "vl x{} n={n}", $s);
                        }
                    }
                };
            }
            check!(1);
            check!(2);
            check!(3);
            check!(4);
        }
    }
}
