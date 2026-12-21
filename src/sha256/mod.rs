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

//! SHA-256 compression: single-stream helpers and a batched, multi-kernel
//! compression layer tuned for the fixed-shape hashing done by XMSS^MT.
//!
//! See `docs/BATCH_HASH.md` for the design, measurements and cost model.
//!
//! # Representation
//! * [`Cv`] is a chaining value / digest in SHA-256 word order: word `i` is
//!   the big-endian decoding of digest bytes `4i..4i+4`.
//! * [`Block`] is a message block as already-decoded big-endian words
//!   `W[0..16]`. Callers build complete, padded blocks; kernels never
//!   byte-swap.
//!
//! # Batch API
//! [`compress_batch`] runs `N = out.len()` independent jobs. Each job starts
//! from a chaining value (shared by all jobs, or one per job) and absorbs
//! `B = blocks.len()` blocks (each position shared by all jobs, or one per
//! job). The planner splits the batch over the available kernels using a
//! per-CPU cost model (see [`Planner`]).
//!
//! # SoA level
//! On x86-64 the lane-parallel kernels are exposed in structure-of-arrays
//! form (`x86::zmm16`, `x86::ymm8`, `x86::xmm4`), for fused XMSS kernels
//! that keep state in vector registers across many compressions.

mod detect;
mod parallel;
mod planner;
pub mod scalar;
#[cfg(target_arch = "x86_64")]
pub mod x86;

pub use detect::{CpuFeatures, CpuKind, cpu_features};
pub use planner::{
    CostModel, DEFAULT_PAR_MIN_JOBS, KernelCost, Plan, PlanStep, Planner, Shape, calibrate,
};

/// Chaining value / digest, SHA-256 word order.
pub type Cv = [u32; 8];
/// Message block as decoded big-endian words `W[0..16]`.
pub type Block = [u32; 16];

/// Most blocks per job accepted by [`compress_batch`].
pub const MAX_BLOCKS: usize = 4;

/// SHA-256 initial hash value.
pub const IV: Cv = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// SHA-256 round constants.
pub const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// A block's full message schedule with the round constants folded in:
/// `wk[t] = W[t] + K[t]` for `t in 0..64`.
///
/// Used for blocks shared by every job of a batch (e.g. constant padding
/// blocks): the schedule is computed once and broadcast, which removes the
/// 48 schedule steps from every lane-parallel compression. Callers that
/// reuse a constant block across many batches can build it once and pass
/// [`BlockIn::SharedScheduled`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[repr(C, align(64))]
pub struct BlockSchedule {
    pub wk: [u32; 64],
}

impl BlockSchedule {
    pub fn new(block: &Block) -> Self {
        BlockSchedule {
            wk: scalar::schedule_wk(block),
        }
    }
}

/// Initial chaining value(s) of a batch.
#[derive(Clone, Copy, Debug)]
pub enum CvIn<'a> {
    /// One chaining value shared by every job (e.g. IV or a midstate).
    Shared(&'a Cv),
    /// One chaining value per job; length must equal the job count.
    PerJob(&'a [Cv]),
}

/// One block position of a batch.
#[derive(Clone, Copy, Debug)]
pub enum BlockIn<'a> {
    /// The same block for every job.
    Shared(&'a Block),
    /// The same block for every job, schedule already expanded.
    SharedScheduled(&'a BlockSchedule),
    /// One block per job; length must equal the job count.
    PerJob(&'a [Block]),
}

/// Block source as seen by kernels: shared blocks are always pre-scheduled.
#[derive(Clone, Copy, Debug)]
pub(crate) enum BlockSrc<'a> {
    Shared(&'a BlockSchedule),
    PerJob(&'a [Block]),
}

/// A validated batch as seen by kernels. Every per-job slice has the same
/// length (the batch's job count); kernels index it with absolute job
/// indices `start..start + out.len()`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Jobs<'a> {
    pub(crate) cv: CvIn<'a>,
    pub(crate) blocks: &'a [BlockSrc<'a>],
}

impl Jobs<'_> {
    #[inline]
    pub(crate) fn cv(&self, j: usize) -> &Cv {
        match self.cv {
            CvIn::Shared(c) => c,
            CvIn::PerJob(s) => &s[j],
        }
    }
}

/// The batch kernels. Every kernel computes the same function; they differ
/// in lane count, CPU requirements and speed. "zmm"/"ymm"/"xmm" kernels
/// all use AVX-512 instructions (`vprord`, `vpternlogd`; AVX-512VL for
/// ymm/xmm).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kernel {
    /// Portable scalar code, 1 job per call. Reference and fallback.
    Scalar,
    /// SHA-NI, 1 stream.
    ShaNi1,
    /// SHA-NI, 2 interleaved streams.
    ShaNi2,
    /// SHA-NI, 3 interleaved streams.
    ShaNi3,
    /// SHA-NI, 4 interleaved streams.
    ShaNi4,
    /// zmm, 16 lanes, one state.
    Zmm16,
    /// zmm, 32 lanes: two 16-lane states interleaved.
    Zmm32,
    /// zmm, 16 lanes, schedule expanded to `W[64]` in memory first.
    Zmm16Pre,
    /// ymm, 8 lanes, one state.
    Ymm8,
    /// ymm, 16 lanes: two 8-lane states interleaved.
    Ymm16,
    /// xmm, 4 lanes, one state.
    Xmm4,
}

impl Kernel {
    pub const ALL: [Kernel; 11] = [
        Kernel::Scalar,
        Kernel::ShaNi1,
        Kernel::ShaNi2,
        Kernel::ShaNi3,
        Kernel::ShaNi4,
        Kernel::Zmm16,
        Kernel::Zmm32,
        Kernel::Zmm16Pre,
        Kernel::Ymm8,
        Kernel::Ymm16,
        Kernel::Xmm4,
    ];

    /// Jobs computed per kernel call.
    pub const fn lanes(self) -> usize {
        match self {
            Kernel::Scalar | Kernel::ShaNi1 => 1,
            Kernel::ShaNi2 => 2,
            Kernel::ShaNi3 => 3,
            Kernel::ShaNi4 | Kernel::Xmm4 => 4,
            Kernel::Ymm8 => 8,
            Kernel::Zmm16 | Kernel::Zmm16Pre | Kernel::Ymm16 => 16,
            Kernel::Zmm32 => 32,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Kernel::Scalar => "scalar",
            Kernel::ShaNi1 => "shani-x1",
            Kernel::ShaNi2 => "shani-x2",
            Kernel::ShaNi3 => "shani-x3",
            Kernel::ShaNi4 => "shani-x4",
            Kernel::Zmm16 => "zmm-x16",
            Kernel::Zmm32 => "zmm-x32",
            Kernel::Zmm16Pre => "zmm-x16-pre",
            Kernel::Ymm8 => "ymm-x8",
            Kernel::Ymm16 => "ymm-x16",
            Kernel::Xmm4 => "xmm-x4",
        }
    }

    pub(crate) const fn index(self) -> usize {
        self as usize
    }

    /// Whether the running CPU can execute this kernel.
    pub fn is_supported(self) -> bool {
        let f = cpu_features();
        match self {
            Kernel::Scalar => true,
            Kernel::ShaNi1 | Kernel::ShaNi2 | Kernel::ShaNi3 | Kernel::ShaNi4 => f.sha,
            Kernel::Zmm16 | Kernel::Zmm32 | Kernel::Zmm16Pre => f.avx512f,
            Kernel::Ymm8 | Kernel::Ymm16 | Kernel::Xmm4 => f.avx512f && f.avx512vl,
        }
    }

    /// Kernels the running CPU supports.
    pub fn supported() -> impl Iterator<Item = Kernel> {
        Kernel::ALL.into_iter().filter(|k| k.is_supported())
    }
}

/// Runs `kernel` on jobs `start..start + out.len()`, `1 <= out.len() <=
/// kernel.lanes()`.
///
/// # Safety
/// `kernel.is_supported()` must be true.
#[inline]
pub(crate) unsafe fn run_kernel(kernel: Kernel, jobs: &Jobs<'_>, start: usize, out: &mut [Cv]) {
    debug_assert!(kernel.is_supported());
    debug_assert!(!out.is_empty() && out.len() <= kernel.lanes());
    match kernel {
        Kernel::Scalar => scalar::batch(jobs, start, out),
        #[cfg(target_arch = "x86_64")]
        // SAFETY (all arms): the caller guarantees the CPU supports the
        // kernel, i.e. the target features each driver is compiled with.
        k => unsafe { x86::run_kernel(k, jobs, start, out) },
        #[cfg(not(target_arch = "x86_64"))]
        _ => unreachable!("kernel not supported on this architecture"),
    }
}

/// Converts 32 digest bytes to a chaining value.
pub fn cv_from_bytes(bytes: &[u8; 32]) -> Cv {
    core::array::from_fn(|i| u32::from_be_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap()))
}

/// Converts a chaining value to 32 digest bytes.
pub fn cv_to_bytes(cv: &Cv) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (o, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(cv) {
        *o = w.to_be_bytes();
    }
    out
}

/// Decodes 64 message bytes into big-endian words.
pub fn block_from_bytes(bytes: &[u8; 64]) -> Block {
    core::array::from_fn(|i| u32::from_be_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap()))
}

/// Encodes a block back to 64 bytes.
pub fn block_to_bytes(block: &Block) -> [u8; 64] {
    let mut out = [0u8; 64];
    for (o, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(block) {
        *o = w.to_be_bytes();
    }
    out
}

/// Builds a block from two 32-byte halves (e.g. `toByte(x,32) || KEY`).
pub fn block_from_halves(lo: &[u8; 32], hi: &[u8; 32]) -> Block {
    let a = cv_from_bytes(lo);
    let b = cv_from_bytes(hi);
    core::array::from_fn(|i| if i < 8 { a[i] } else { b[i - 8] })
}

/// Chaining value after compressing a 64-byte prefix from the IV.
pub fn midstate(prefix: &[u8; 64]) -> Cv {
    let mut cv = IV;
    compress(&mut cv, &[block_from_bytes(prefix)]);
    cv
}

/// Compresses `blocks` into `cv` with the fastest single-stream kernel.
pub fn compress(cv: &mut Cv, blocks: &[Block]) {
    #[cfg(target_arch = "x86_64")]
    if cpu_features().sha {
        for b in blocks {
            // SAFETY: SHA-NI support checked above.
            unsafe { x86::shani::compress1(cv, b) };
        }
        return;
    }
    for b in blocks {
        scalar::compress_block(cv, b);
    }
}

/// Compresses whole 64-byte blocks of `data` (length a multiple of 64).
pub fn compress_bytes(cv: &mut Cv, data: &[u8]) {
    debug_assert_eq!(data.len() % 64, 0);
    #[cfg(target_arch = "x86_64")]
    if cpu_features().sha {
        // SAFETY: SHA-NI support checked above.
        unsafe { x86::shani::compress_bytes(cv, data) };
        return;
    }
    for chunk in data.as_chunks::<64>().0 {
        scalar::compress_block(cv, &block_from_bytes(chunk));
    }
}

/// One-shot SHA-256 of `data` (single stream, best available kernel).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut cv = IV;
    let full = data.len() / 64 * 64;
    compress_bytes(&mut cv, &data[..full]);
    let rest = &data[full..];
    let mut tail = [0u8; 128];
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] = 0x80;
    let tail_len = if rest.len() < 56 { 64 } else { 128 };
    let bits = (data.len() as u64).wrapping_mul(8);
    tail[tail_len - 8..tail_len].copy_from_slice(&bits.to_be_bytes());
    compress_bytes(&mut cv, &tail[..tail_len]);
    cv_to_bytes(&cv)
}

/// Batch compression with the process-wide default [`Planner`]
/// (single-threaded, cost model for the detected CPU).
///
/// `out.len()` is the job count `N`. Panics if a per-job slice's length is
/// not `N` or if `blocks.len() > MAX_BLOCKS`. With `blocks` empty, every
/// job's output is its initial chaining value.
pub fn compress_batch(cv: CvIn<'_>, blocks: &[BlockIn<'_>], out: &mut [Cv]) {
    Planner::global().compress_batch(cv, blocks, out)
}
