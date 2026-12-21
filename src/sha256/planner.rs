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

//! Cost model and planner: decomposes a batch of `N` jobs into kernel calls.
//!
//! The cost of one kernel call is modelled as linear in the batch shape:
//!
//! ```text
//! cost(k) = base + cv_per_job * [CV is per-job]
//!                + block_per_job * (#per-job blocks)
//!                + block_shared  * (#shared blocks)
//! ```
//!
//! independent of how many of the kernel's lanes are used. For each shape
//! the planner precomputes, by dynamic programming over
//! `n < TABLE`, the cheapest first call for `n` remaining jobs; larger
//! batches peel off calls of the "bulk" kernel (lowest cost per lane) until
//! fewer than `TABLE` jobs remain. Executing a plan is then a table lookup
//! per kernel call.

use super::{
    Block, BlockIn, BlockSchedule, BlockSrc, Cv, CvIn, Jobs, Kernel, MAX_BLOCKS, cpu_features,
    detect::CpuKind, run_kernel,
};
use std::sync::OnceLock;

const NK: usize = Kernel::ALL.len();
/// Remainders below this are planned exactly; must be >= 2x the largest
/// kernel lane count.
const TABLE: usize = 64;
const NSHAPES: usize = 2 * (MAX_BLOCKS + 1) * (MAX_BLOCKS + 1);

/// Cost of one call of a kernel, in arbitrary but consistent units (the
/// built-in tables use core cycles).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct KernelCost {
    /// Fixed cost per call (call overhead, output transpose/store, shared
    /// CV broadcast).
    pub base: f32,
    /// Extra cost when the initial CV is per-job (load + transpose).
    pub cv_per_job: f32,
    /// Cost per per-job block (load + transpose + schedule + rounds).
    pub block_per_job: f32,
    /// Cost per shared, pre-scheduled block (rounds only).
    pub block_shared: f32,
}

impl KernelCost {
    pub const fn new(base: f32, cv_per_job: f32, block_per_job: f32, block_shared: f32) -> Self {
        KernelCost {
            base,
            cv_per_job,
            block_per_job,
            block_shared,
        }
    }

    pub fn eval(&self, shape: Shape) -> f32 {
        self.base
            + if shape.cv_per_job {
                self.cv_per_job
            } else {
                0.0
            }
            + self.block_per_job * shape.per_job_blocks as f32
            + self.block_shared * shape.shared_blocks as f32
    }
}

/// Per-kernel call costs for one CPU. `None` = never use the kernel.
#[derive(Clone, Debug, PartialEq)]
pub struct CostModel {
    pub name: &'static str,
    pub kernels: [Option<KernelCost>; NK],
}

impl CostModel {
    /// Measured on a Ryzen 9 7950X (Zen4) at 4.5 GHz, core cycles per call,
    /// via `cargo bench --bench sha256 -- calibrate` (see docs/BATCH_HASH.md).
    pub fn zen4() -> Self {
        let mut k = [None; NK];
        // (base, cv_per_job, block_per_job, block_shared); mean of three
        // calibration runs, data in L1, one core of an otherwise idle CCD.
        k[Kernel::Scalar.index()] = Some(KernelCost::new(21.7, 0.0, 829.6, 506.2));
        k[Kernel::ShaNi1.index()] = Some(KernelCost::new(0.0, 2.5, 101.4, 79.1));
        k[Kernel::ShaNi2.index()] = Some(KernelCost::new(0.0, 1.3, 132.6, 113.2));
        k[Kernel::ShaNi3.index()] = Some(KernelCost::new(0.0, 3.5, 168.7, 134.2));
        k[Kernel::ShaNi4.index()] = Some(KernelCost::new(9.7, 4.8, 222.9, 134.9));
        k[Kernel::Zmm16.index()] = Some(KernelCost::new(62.2, 5.8, 1035.7, 794.5));
        k[Kernel::Zmm32.index()] = Some(KernelCost::new(120.0, 1.4, 1968.9, 1240.1));
        k[Kernel::Zmm16Pre.index()] = Some(KernelCost::new(36.2, 22.0, 1250.2, 796.5));
        k[Kernel::Ymm8.index()] = Some(KernelCost::new(18.7, 5.5, 614.9, 530.0));
        k[Kernel::Ymm16.index()] = Some(KernelCost::new(50.9, 7.8, 972.2, 642.6));
        k[Kernel::Xmm4.index()] = Some(KernelCost::new(6.1, 6.1, 601.9, 520.2));
        CostModel {
            name: "zen4 (measured)",
            kernels: k,
        }
    }

    /// PLACEHOLDER for Zen5 (no Zen5 hardware was available). Derived from
    /// the Zen4 table assuming full-width 512-bit execution (zmm costs
    /// halved, ymm/xmm/SHA-NI unchanged). Re-calibrate on real hardware
    /// with [`CostModel::calibrate`] and replace.
    pub fn zen5_placeholder() -> Self {
        let mut m = Self::zen4();
        m.name = "zen5 (PLACEHOLDER, derived from zen4)";
        for k in [Kernel::Zmm16, Kernel::Zmm32, Kernel::Zmm16Pre] {
            if let Some(c) = &mut m.kernels[k.index()] {
                c.cv_per_job *= 0.5;
                c.block_per_job *= 0.5;
                c.block_shared *= 0.5;
            }
        }
        m
    }

    /// Built-in defaults for a CPU family.
    pub fn for_cpu(kind: CpuKind) -> Self {
        match kind {
            CpuKind::Zen5 => Self::zen5_placeholder(),
            CpuKind::Zen4 | CpuKind::Other => Self::zen4(),
        }
    }

    /// Cost of one call of `k` for `shape`, if the model allows `k`.
    pub fn cost(&self, k: Kernel, shape: Shape) -> Option<f32> {
        self.kernels[k.index()].map(|c| c.eval(shape))
    }

    /// Measures every supported kernel on this machine (takes a few tens
    /// of milliseconds). Units: TSC ticks on x86-64, else nanoseconds.
    pub fn calibrate() -> Self {
        let mut k = [None; NK];
        for kernel in Kernel::supported() {
            k[kernel.index()] = Some(calibrate::measure_kernel(kernel, 7));
        }
        CostModel {
            name: "calibrated",
            kernels: k,
        }
    }
}

/// Batch shape as far as cost is concerned (block order does not matter).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Shape {
    pub cv_per_job: bool,
    pub per_job_blocks: u8,
    pub shared_blocks: u8,
}

impl Shape {
    pub fn new(cv_per_job: bool, per_job_blocks: usize, shared_blocks: usize) -> Self {
        assert!(per_job_blocks + shared_blocks <= MAX_BLOCKS);
        Shape {
            cv_per_job,
            per_job_blocks: per_job_blocks as u8,
            shared_blocks: shared_blocks as u8,
        }
    }

    fn of(jobs: &Jobs<'_>) -> Self {
        let p = jobs
            .blocks
            .iter()
            .filter(|b| matches!(b, BlockSrc::PerJob(_)))
            .count();
        Shape::new(matches!(jobs.cv, CvIn::PerJob(_)), p, jobs.blocks.len() - p)
    }

    fn index(self) -> usize {
        (self.cv_per_job as usize * (MAX_BLOCKS + 1) + self.per_job_blocks as usize)
            * (MAX_BLOCKS + 1)
            + self.shared_blocks as usize
    }
}

/// One step of a plan: `calls` calls of `kernel` covering `jobs` jobs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlanStep {
    pub kernel: Kernel,
    pub calls: usize,
    pub jobs: usize,
}

/// The decomposition the planner would use for a given shape and `N`.
#[derive(Clone, Debug, PartialEq)]
pub struct Plan {
    pub steps: Vec<PlanStep>,
    /// Estimated cost (cost-model units).
    pub cost: f32,
}

impl core::fmt::Display for Plan {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for (i, s) in self.steps.iter().enumerate() {
            if i > 0 {
                f.write_str(" + ")?;
            }
            if s.calls == 1 {
                write!(f, "{}", s.kernel.name())?;
            } else {
                write!(f, "{}x{}", s.calls, s.kernel.name())?;
            }
            let full = s.calls * s.kernel.lanes();
            if s.jobs != full {
                write!(f, "[{}/{}]", s.jobs, full)?;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct ShapeTable {
    bulk: Kernel,
    /// `first[n]`: kernel of the first call when `n` jobs remain.
    first: [Kernel; TABLE],
    /// `best[n]`: optimal cost for `n` jobs.
    best: [f32; TABLE],
}

/// Batch planner: cost model + allowed kernels + threading policy.
///
/// The process-wide default ([`Planner::global`], used by
/// [`super::compress_batch`]) is single-threaded with the built-in cost
/// model for the detected CPU. Build your own to force kernels (tests,
/// benchmarks), use a calibrated model, or enable threading.
#[derive(Clone, Debug)]
pub struct Planner {
    model: CostModel,
    allowed: [bool; NK],
    tables: Vec<ShapeTable>,
    threads: usize,
    par_min_jobs: usize,
}

/// Default minimum batch size before work is split across threads (see
/// docs/BATCH_HASH.md, "Threading").
pub const DEFAULT_PAR_MIN_JOBS: usize = 2048;

impl Default for Planner {
    fn default() -> Self {
        Self::new()
    }
}

impl Planner {
    /// Single-threaded planner using every supported kernel and the
    /// built-in cost model for the detected CPU.
    pub fn new() -> Self {
        Self::with_cost_model(CostModel::for_cpu(cpu_features().kind))
    }

    /// Single-threaded planner with an explicit cost model.
    pub fn with_cost_model(model: CostModel) -> Self {
        let mut p = Planner {
            model,
            allowed: [true; NK],
            tables: Vec::new(),
            threads: 1,
            par_min_jobs: DEFAULT_PAR_MIN_JOBS,
        };
        p.rebuild();
        p
    }

    /// The shared default planner.
    pub fn global() -> &'static Planner {
        static GLOBAL: OnceLock<Planner> = OnceLock::new();
        GLOBAL.get_or_init(Planner::new)
    }

    /// A planner that uses only `kernel` (every call, partial last call).
    /// `None` if the CPU does not support it. For tests and benchmarks.
    pub fn only(kernel: Kernel) -> Option<Self> {
        if !kernel.is_supported() {
            return None;
        }
        let mut model = CostModel::zen4();
        model.name = "forced";
        model.kernels = [None; NK];
        model.kernels[kernel.index()] = Some(KernelCost::new(1.0, 0.0, 0.0, 0.0));
        Some(Self::with_cost_model(model))
    }

    /// Restricts planning to `kernels` (unsupported ones are ignored; the
    /// scalar kernel is kept as a last resort if nothing else remains).
    pub fn restrict(mut self, kernels: &[Kernel]) -> Self {
        self.allowed = [false; NK];
        for k in kernels {
            self.allowed[k.index()] = true;
        }
        self.rebuild();
        self
    }

    /// Maximum threads per batch (1 = never spawn). The calling thread
    /// takes part. With the `rayon` feature, work runs on rayon's global
    /// pool, so nesting inside rayon tasks does not oversubscribe.
    pub fn threads(mut self, threads: usize) -> Self {
        self.threads = threads.max(1);
        self
    }

    /// Minimum jobs per batch before threading is used.
    pub fn par_min_jobs(mut self, n: usize) -> Self {
        self.par_min_jobs = n.max(1);
        self
    }

    pub fn cost_model(&self) -> &CostModel {
        &self.model
    }

    pub fn max_threads(&self) -> usize {
        self.threads
    }

    fn usable(&self, k: Kernel) -> bool {
        self.allowed[k.index()] && k.is_supported() && self.model.kernels[k.index()].is_some()
    }

    fn rebuild(&mut self) {
        let mut kernels: Vec<Kernel> = Kernel::ALL
            .into_iter()
            .filter(|&k| self.usable(k))
            .collect();
        if kernels.is_empty() {
            // Nothing usable: fall back to scalar so planning never fails.
            kernels.push(Kernel::Scalar);
            self.model.kernels[Kernel::Scalar.index()]
                .get_or_insert(KernelCost::new(1.0, 0.0, 1.0, 1.0));
        }
        assert!(kernels.iter().all(|k| 2 * k.lanes() <= TABLE));
        self.tables = (0..NSHAPES)
            .map(|idx| {
                let shape = Shape {
                    cv_per_job: idx / ((MAX_BLOCKS + 1) * (MAX_BLOCKS + 1)) == 1,
                    per_job_blocks: ((idx / (MAX_BLOCKS + 1)) % (MAX_BLOCKS + 1)) as u8,
                    shared_blocks: (idx % (MAX_BLOCKS + 1)) as u8,
                };
                self.build_table(&kernels, shape)
            })
            .collect();
    }

    fn build_table(&self, kernels: &[Kernel], shape: Shape) -> ShapeTable {
        let cost = |k: Kernel| self.model.cost(k, shape).unwrap();
        // Bulk kernel: lowest cost per lane; ties go to more lanes.
        let bulk = *kernels
            .iter()
            .min_by(|&&a, &&b| {
                let (ca, cb) = (cost(a) / a.lanes() as f32, cost(b) / b.lanes() as f32);
                ca.total_cmp(&cb).then(b.lanes().cmp(&a.lanes()))
            })
            .unwrap();
        let mut best = [0f32; TABLE];
        let mut first = [bulk; TABLE];
        for n in 1..TABLE {
            best[n] = f32::INFINITY;
            for &k in kernels {
                let c = cost(k) + best[n - n.min(k.lanes())];
                // Prefer the first strictly cheaper option; kernels are in
                // Kernel::ALL order, so ties favour simpler kernels.
                if c < best[n] - 1e-3 {
                    best[n] = c;
                    first[n] = k;
                }
            }
        }
        ShapeTable { bulk, first, best }
    }

    /// The decomposition used for `n` jobs of `shape`.
    pub fn plan(&self, shape: Shape, n: usize) -> Plan {
        let t = &self.tables[shape.index()];
        let mut steps: Vec<PlanStep> = Vec::new();
        let mut push = |k: Kernel, jobs: usize| match steps.last_mut() {
            Some(s) if s.kernel == k => {
                s.calls += 1;
                s.jobs += jobs;
            }
            _ => steps.push(PlanStep {
                kernel: k,
                calls: 1,
                jobs,
            }),
        };
        let mut cost = 0.0;
        let mut rest = n;
        while rest >= TABLE {
            push(t.bulk, t.bulk.lanes());
            cost += self.model.cost(t.bulk, shape).unwrap();
            rest -= t.bulk.lanes();
        }
        cost += t.best[rest];
        while rest > 0 {
            let k = t.first[rest];
            let c = rest.min(k.lanes());
            push(k, c);
            rest -= c;
        }
        Plan { steps, cost }
    }

    /// Batch compression; see [`super::compress_batch`].
    pub fn compress_batch(&self, cv: CvIn<'_>, blocks: &[BlockIn<'_>], out: &mut [Cv]) {
        let n = out.len();
        assert!(
            blocks.len() <= MAX_BLOCKS,
            "at most {MAX_BLOCKS} blocks per job"
        );
        if let CvIn::PerJob(c) = cv {
            assert_eq!(c.len(), n, "per-job CV count must equal out.len()");
        }
        let mut scheds: [Option<BlockSchedule>; MAX_BLOCKS] = [None, None, None, None];
        for (i, b) in blocks.iter().enumerate() {
            match b {
                BlockIn::PerJob(s) => {
                    assert_eq!(s.len(), n, "per-job block count must equal out.len()")
                }
                BlockIn::Shared(b) if n > 0 => scheds[i] = Some(BlockSchedule::new(b)),
                _ => {}
            }
        }
        if n == 0 {
            return;
        }
        if blocks.is_empty() {
            for (j, o) in out.iter_mut().enumerate() {
                *o = match cv {
                    CvIn::Shared(c) => *c,
                    CvIn::PerJob(s) => s[j],
                };
            }
            return;
        }
        const EMPTY: &[Block] = &[];
        let mut srcs = [BlockSrc::PerJob(EMPTY); MAX_BLOCKS];
        for (i, b) in blocks.iter().enumerate() {
            srcs[i] = match *b {
                BlockIn::Shared(_) => BlockSrc::Shared(scheds[i].as_ref().unwrap()),
                BlockIn::SharedScheduled(s) => BlockSrc::Shared(s),
                BlockIn::PerJob(s) => BlockSrc::PerJob(s),
            };
        }
        let jobs = Jobs {
            cv,
            blocks: &srcs[..blocks.len()],
        };
        let table = &self.tables[Shape::of(&jobs).index()];
        if self.threads > 1 && n >= self.par_min_jobs {
            super::parallel::run(
                self.threads,
                &|start, out| run_seq(table, &jobs, start, out),
                out,
            );
        } else {
            run_seq(table, &jobs, 0, out);
        }
    }
}

/// Executes the plan for jobs `start..start + out.len()`.
fn run_seq(t: &ShapeTable, jobs: &Jobs<'_>, mut start: usize, out: &mut [Cv]) {
    let mut rest = out;
    let bl = t.bulk.lanes();
    while rest.len() >= TABLE {
        let (a, b) = rest.split_at_mut(bl);
        // SAFETY: tables only contain supported kernels (Planner::rebuild).
        unsafe { run_kernel(t.bulk, jobs, start, a) };
        start += bl;
        rest = b;
    }
    while !rest.is_empty() {
        let k = t.first[rest.len()];
        let (a, b) = rest.split_at_mut(rest.len().min(k.lanes()));
        // SAFETY: as above.
        unsafe { run_kernel(k, jobs, start, a) };
        start += a.len();
        rest = b;
    }
}

/// Kernel timing used by [`CostModel::calibrate`] and the benchmarks.
pub mod calibrate {
    use super::*;

    /// Monotonic tick counter: TSC on x86-64, else nanoseconds.
    #[inline]
    pub fn ticks() -> u64 {
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: RDTSC is available on every x86-64 CPU.
            unsafe { core::arch::x86_64::_rdtsc() }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            static START: OnceLock<std::time::Instant> = OnceLock::new();
            START
                .get_or_init(std::time::Instant::now)
                .elapsed()
                .as_nanos() as u64
        }
    }

    fn fill(seed: &mut u64, words: &mut [u32]) {
        for w in words {
            *seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *w = (*seed >> 32) as u32;
        }
    }

    /// Minimum (over `reps` repetitions) ticks per call of `kernel` for a
    /// shape with `cv_per_job` and the given block kinds (`true` = per-job).
    pub fn ticks_per_call(kernel: Kernel, cv_per_job: bool, per_job: &[bool], reps: usize) -> f64 {
        assert!(kernel.is_supported());
        let lanes = kernel.lanes();
        let calls = 8;
        let n = lanes * calls;
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut cvs = vec![[0u32; 8]; n];
        fill(&mut seed, cvs.as_flattened_mut());
        let mut blocks: Vec<Vec<Block>> = Vec::new();
        for _ in per_job {
            let mut b = vec![[0u32; 16]; n];
            fill(&mut seed, b.as_flattened_mut());
            blocks.push(b);
        }
        let scheds: Vec<BlockSchedule> = blocks.iter().map(|b| BlockSchedule::new(&b[0])).collect();
        let srcs: Vec<BlockSrc<'_>> = per_job
            .iter()
            .enumerate()
            .map(|(i, &pj)| {
                if pj {
                    BlockSrc::PerJob(&blocks[i])
                } else {
                    BlockSrc::Shared(&scheds[i])
                }
            })
            .collect();
        let shared_cv = cvs[0];
        let jobs = Jobs {
            cv: if cv_per_job {
                CvIn::PerJob(&cvs)
            } else {
                CvIn::Shared(&shared_cv)
            },
            blocks: &srcs,
        };
        let mut out = vec![[0u32; 8]; n];
        let inner = (20_000 / (lanes * per_job.len().max(1))).max(4);
        let mut best = f64::MAX;
        for _ in 0..reps {
            let t0 = ticks();
            for _ in 0..inner {
                for c in 0..calls {
                    // SAFETY: kernel support asserted above.
                    unsafe {
                        run_kernel(
                            kernel,
                            &jobs,
                            c * lanes,
                            &mut out[c * lanes..(c + 1) * lanes],
                        )
                    };
                }
                core::hint::black_box(&mut out);
            }
            let t = (ticks() - t0) as f64 / (inner * calls) as f64;
            best = best.min(t);
        }
        best
    }

    /// Fits the linear cost model for one kernel from four shapes.
    pub fn measure_kernel(kernel: Kernel, reps: usize) -> KernelCost {
        let c1 = ticks_per_call(kernel, false, &[true], reps);
        let c2 = ticks_per_call(kernel, true, &[true], reps);
        let c3 = ticks_per_call(kernel, false, &[true, true], reps);
        let c4 = ticks_per_call(kernel, false, &[true, false], reps);
        let block = c3 - c1;
        KernelCost {
            base: (c1 - block).max(0.0) as f32,
            cv_per_job: (c2 - c1).max(0.0) as f32,
            block_per_job: block as f32,
            block_shared: (c4 - c1).max(0.0) as f32,
        }
    }
}
