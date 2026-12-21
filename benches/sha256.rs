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

//! SHA-256 batch-layer benchmarks (custom harness).
//!
//!   taskset -c 2 cargo bench --bench sha256 -- [SECTION...]
//!
//! Sections: uarch-free `kernels`, `soa`, `single`, `planner`, `threads`,
//! `calibrate` (default: all but `threads` and `calibrate`). Times are TSC
//! ticks, equal to core cycles on the pinned-frequency dev box. Threaded
//! numbers need more than one core in the affinity mask, e.g.
//! `taskset -c 0-7`.

use std::time::Instant;
use xmss_mt::sha256::{
    Block, BlockIn, BlockSchedule, Cv, CvIn, Kernel, Planner, Shape, calibrate, compress, scalar,
    sha256,
};

fn ticks() -> u64 {
    calibrate::ticks()
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 32) as u32
    }
    fn cvs(&mut self, n: usize) -> Vec<Cv> {
        (0..n)
            .map(|_| core::array::from_fn(|_| self.next()))
            .collect()
    }
    fn blocks(&mut self, n: usize) -> Vec<Block> {
        (0..n)
            .map(|_| core::array::from_fn(|_| self.next()))
            .collect()
    }
}

/// Min over `reps` of average ticks per call of `f`, auto-scaling the
/// inner loop to ~`target` ticks.
fn time<F: FnMut()>(mut f: F, target: u64, reps: usize) -> f64 {
    f();
    let t0 = ticks();
    f();
    let one = (ticks() - t0).max(1);
    let inner = (target / one).clamp(1, 1 << 24);
    let mut best = f64::MAX;
    for _ in 0..reps {
        let t0 = ticks();
        for _ in 0..inner {
            f();
        }
        best = best.min((ticks() - t0) as f64 / inner as f64);
    }
    best
}

fn kernels() {
    println!(
        "== AoS kernels: linear cost-model fit (ticks per call) and cycles per compression =="
    );
    println!(
        "{:<16} {:>5} {:>7} {:>7} {:>8} {:>8} | {:>9} {:>9} {:>9} {:>9}",
        "kernel", "lanes", "base", "cv_pj", "blk_pj", "blk_sh", "PRF", "chain", "shared", "H(3blk)"
    );
    println!(
        "{:<16} {:>5} {:>7} {:>7} {:>8} {:>8} | {:>9} {:>9} {:>9} {:>9}",
        "", "", "", "", "", "", "cyc/cmp", "cyc/cmp", "cyc/cmp", "cyc/cmp"
    );
    for k in Kernel::supported() {
        let c = calibrate::measure_kernel(k, 9);
        let l = k.lanes() as f32;
        let prf = (c.base + c.block_per_job) / l;
        let chain = (c.base + c.cv_per_job + c.block_per_job) / l;
        let shared = (c.base + c.block_shared) / l;
        let h = (c.base + 2.0 * c.block_per_job + c.block_shared) / (3.0 * l);
        println!(
            "{:<16} {:>5} {:>7.1} {:>7.1} {:>8.1} {:>8.1} | {:>9.1} {:>9.1} {:>9.1} {:>9.1}",
            k.name(),
            k.lanes(),
            c.base,
            c.cv_per_job,
            c.block_per_job,
            c.block_shared,
            prf,
            chain,
            shared,
            h
        );
    }
    println!(
        "  PRF = shared CV + 1 per-job block; chain = per-job CV + 1 per-job block (WOTS step);\n  \
         shared = shared CV + 1 shared block; H = shared CV + 2 per-job + 1 shared block.\n"
    );
}

#[cfg(target_arch = "x86_64")]
mod soa {
    use super::*;
    use xmss_mt::sha256::x86::{xmm4, ymm8, zmm16};

    macro_rules! soa_bench {
        ($name:ident, $m:ident, $feat:literal) => {
            /// Ticks per lane: [x1, x2, x1 pre-W64, x1 shared, x2 shared,
            /// x1 chained, x2 chained].
            #[target_feature(enable = $feat)]
            fn $name() -> [f64; 7] {
                let mut rng = Rng(7);
                let cv = rng.cvs(1)[0];
                let blk = rng.blocks(1)[0];
                let sched = BlockSchedule::new(&blk);
                let lanes = $m::LANES as f64;
                let blocks: [Block; $m::LANES] = rng.blocks($m::LANES).try_into().unwrap();
                let w0 = $m::load_blocks(&blocks);
                let w2 = [
                    w0,
                    $m::load_blocks(&rng.blocks($m::LANES).try_into().unwrap()),
                ];
                let mut st1 = $m::splat_cv(&cv);
                let mut st2 = [st1, $m::splat_cv(&rng.cvs(1)[0])];
                let t = 2_000_000;
                let x1 = time(|| $m::compress(&mut st1, core::hint::black_box(&w0)), t, 9) / lanes;
                let x2 = time(
                    || $m::compress_n::<2>(&mut st2, core::hint::black_box(&w2)),
                    t,
                    9,
                ) / (2.0 * lanes);
                let pre = time(
                    || $m::compress_pre(&mut st1, core::hint::black_box(&w0)),
                    t,
                    9,
                ) / lanes;
                let sh1 = time(
                    || $m::compress_shared(&mut st1, core::hint::black_box(&sched)),
                    t,
                    9,
                ) / lanes;
                let sh2 = time(
                    || $m::compress_shared_n::<2>(&mut st2, core::hint::black_box(&sched)),
                    t,
                    9,
                ) / (2.0 * lanes);
                // Chained (WOTS-like): next block = previous output || padding,
                // CV = a fixed per-chain midstate.
                let pad = $m::splat_word(0x8000_0000);
                let len = $m::splat_word(768);
                let base = st2;
                let mut x = st2;
                let ch = |x: &mut [[$m::V; 8]; 2], n: usize| {
                    let mut w = [[$m::splat_word(0); 16]; 2];
                    let mut s = base;
                    for g in 0..2 {
                        w[g][..8].copy_from_slice(&x[g]);
                        w[g][8] = pad;
                        w[g][15] = len;
                    }
                    if n == 1 {
                        $m::compress(&mut s[0], &w[0]);
                    } else {
                        $m::compress_n::<2>(&mut s, &w);
                    }
                    *x = s;
                };
                let c1 = time(|| ch(&mut x, 1), t, 9) / lanes;
                let c2 = time(|| ch(&mut x, 2), t, 9) / (2.0 * lanes);
                core::hint::black_box((st1, st2, x));
                [x1, x2, pre, sh1, sh2, c1, c2]
            }
        };
    }
    soa_bench!(bench_zmm16, zmm16, "avx512f");
    soa_bench!(bench_ymm8, ymm8, "avx512f,avx512vl");
    soa_bench!(bench_xmm4, xmm4, "avx512f,avx512vl");

    #[target_feature(enable = "avx512f")]
    fn transposes_zmm16() -> [f64; 3] {
        let mut rng = Rng(9);
        let blocks: [Block; 16] = rng.blocks(16).try_into().unwrap();
        let cvs: [Cv; 16] = rng.cvs(16).try_into().unwrap();
        let mut out = [[0u32; 8]; 16];
        let lb = time(
            || _ = core::hint::black_box(zmm16::load_blocks(core::hint::black_box(&blocks))),
            200_000,
            9,
        );
        let lc = time(
            || _ = core::hint::black_box(zmm16::load_cvs(core::hint::black_box(&cvs))),
            200_000,
            9,
        );
        let s = zmm16::load_cvs(&cvs);
        let sc = time(
            || {
                zmm16::store_cvs(core::hint::black_box(&s), &mut out);
                core::hint::black_box(&mut out);
            },
            200_000,
            9,
        );
        [lb, lc, sc]
    }

    pub fn run() {
        if !Kernel::Ymm8.is_supported() {
            println!("(SoA benches need AVX-512VL)\n");
            return;
        }
        println!("== SoA (register-resident) vs AoS, cycles per compression ==");
        println!(
            "{:<5} {:>7} {:>7} {:>8} {:>8} {:>8} {:>8} {:>8} | {:>9} {:>9} {:>9} {:>9}",
            "",
            "x1",
            "x2",
            "x1 preW",
            "x1 shrd",
            "x2 shrd",
            "x1 chain",
            "x2 chain",
            "AoS1 PRF",
            "AoS1 chn",
            "AoS2 PRF",
            "AoS2 chn"
        );
        // SAFETY: features checked above.
        let rows = unsafe {
            [
                ("zmm", bench_zmm16(), Kernel::Zmm16, Some(Kernel::Zmm32)),
                ("ymm", bench_ymm8(), Kernel::Ymm8, Some(Kernel::Ymm16)),
                ("xmm", bench_xmm4(), Kernel::Xmm4, None),
            ]
        };
        for (name, r, k1, k2) in rows {
            let aos = |k: Kernel, cvpj: bool| {
                calibrate::ticks_per_call(k, cvpj, &[true], 9) / k.lanes() as f64
            };
            let (p2, c2) = match k2 {
                Some(k) => (
                    format!("{:>9.1}", aos(k, false)),
                    format!("{:>9.1}", aos(k, true)),
                ),
                None => (format!("{:>9}", "-"), format!("{:>9}", "-")),
            };
            println!(
                "{:<5} {:>7.1} {:>7.1} {:>8.1} {:>8.1} {:>8.1} {:>8.1} {:>8.1} | {:>9.1} {:>9.1} {} {}",
                name,
                r[0],
                r[1],
                r[2],
                r[3],
                r[4],
                r[5],
                r[6],
                aos(k1, false),
                aos(k1, true),
                p2,
                c2
            );
        }
        println!(
            "  x2 = two independent states interleaved (compress_n::<2>); chain = output feeds next block."
        );
        println!(
            "  Port bound (Zen4): per-job 1624 ops -> 50.75 cyc/lane (zmm, ymm); shared 1096 ops -> 34.25."
        );
        // SAFETY: features checked above.
        let t = unsafe { transposes_zmm16() };
        println!(
            "  zmm16 transposes alone, ticks/call: load_blocks {:.1}, load_cvs {:.1}, store_cvs {:.1}\n",
            t[0], t[1], t[2]
        );
    }
}

fn single() {
    println!("== single stream ==");
    let mut rng = Rng(3);
    let blk = rng.blocks(1)[0];
    let mut cv = rng.cvs(1)[0];
    let t = time(
        || scalar::compress_block(&mut cv, core::hint::black_box(&blk)),
        1_000_000,
        9,
    );
    println!("scalar compress_block        {t:8.1} cyc/block");
    let t = time(
        || compress(&mut cv, core::hint::black_box(&[blk])),
        1_000_000,
        9,
    );
    println!("compress (best single-stream){t:8.1} cyc/block (dependent chain)");
    let data = vec![0x5au8; 1 << 20];
    let t = time(
        || _ = core::hint::black_box(sha256(core::hint::black_box(&data))),
        20_000_000,
        5,
    );
    println!(
        "sha256 one-shot, 1 MiB       {:8.2} cyc/byte",
        t / data.len() as f64
    );
    let t = time(
        || _ = core::hint::black_box(sha256(core::hint::black_box(&data[..96]))),
        1_000_000,
        9,
    );
    println!("sha256 one-shot, 96 B        {t:8.1} cyc/hash\n");
}

struct Batch {
    cvs: Vec<Cv>,
    b0: Vec<Block>,
    b1: Vec<Block>,
    shared: BlockSchedule,
    iv: Cv,
}

impl Batch {
    fn new(n: usize) -> Self {
        let mut rng = Rng(11);
        Batch {
            cvs: rng.cvs(n),
            b0: rng.blocks(n),
            b1: rng.blocks(n),
            shared: BlockSchedule::new(&rng.blocks(1)[0]),
            iv: xmss_mt::sha256::IV,
        }
    }
    /// (name, compressions per job, run)
    fn run(&self, p: &Planner, shape: usize, out: &mut [Cv]) {
        match shape {
            0 => p.compress_batch(CvIn::PerJob(&self.cvs), &[BlockIn::PerJob(&self.b0)], out),
            1 => p.compress_batch(CvIn::Shared(&self.iv), &[BlockIn::PerJob(&self.b0)], out),
            _ => p.compress_batch(
                CvIn::Shared(&self.iv),
                &[
                    BlockIn::PerJob(&self.b0),
                    BlockIn::PerJob(&self.b1),
                    BlockIn::SharedScheduled(&self.shared),
                ],
                out,
            ),
        }
    }
}

const SHAPES: [(&str, usize, Shape); 3] = [
    (
        "chain",
        1,
        Shape {
            cv_per_job: true,
            per_job_blocks: 1,
            shared_blocks: 0,
        },
    ),
    (
        "PRF",
        1,
        Shape {
            cv_per_job: false,
            per_job_blocks: 1,
            shared_blocks: 0,
        },
    ),
    (
        "H",
        3,
        Shape {
            cv_per_job: false,
            per_job_blocks: 2,
            shared_blocks: 1,
        },
    ),
];

fn planner() {
    let sizes: Vec<usize> = (1..=17)
        .chain([32, 34, 48, 67, 134, 1000, 100_000, 1_000_000])
        .collect();
    let st = Planner::new();
    let ncpu = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let mt = Planner::new().threads(ncpu);
    println!(
        "== planner: cycles per compression (single thread; {ncpu}-thread column uses the threaded planner) =="
    );
    println!("cost model: {}", st.cost_model().name);
    println!(
        "{:>8} | {:>8} {:>8} {:>8} | {:>8} {:>8} {:>8} | plan (chain shape)",
        "N", "chain", "PRF", "H", "chain-mt", "PRF-mt", "H-mt"
    );
    let big = Batch::new(1_000_000);
    for &n in &sizes {
        let mut out = vec![[0u32; 8]; n];
        let mut row = Vec::new();
        for p in [&st, &mt] {
            for (si, (_, per, _)) in SHAPES.iter().enumerate() {
                if std::ptr::eq(p, &mt) && n < 1000 {
                    row.push(f64::NAN);
                    continue;
                }
                let target = if n >= 100_000 { 50_000_000 } else { 2_000_000 };
                let b = Batch {
                    cvs: big.cvs[..n].to_vec(),
                    b0: big.b0[..n].to_vec(),
                    b1: big.b1[..n].to_vec(),
                    shared: big.shared.clone(),
                    iv: big.iv,
                };
                let t = time(|| b.run(p, si, &mut out), target, 5);
                row.push(t / (n * per) as f64);
            }
        }
        let fmt = |x: f64| {
            if x.is_nan() {
                format!("{:>8}", "-")
            } else {
                format!("{x:>8.1}")
            }
        };
        println!(
            "{n:>8} | {} {} {} | {} {} {} | {}",
            fmt(row[0]),
            fmt(row[1]),
            fmt(row[2]),
            fmt(row[3]),
            fmt(row[4]),
            fmt(row[5]),
            st.plan(SHAPES[0].2, n)
        );
    }
    println!();
    println!("plans for the other shapes:");
    for &n in &[1usize, 3, 5, 12, 17, 34, 67, 134] {
        println!(
            "  N={n:<4} PRF: {:<40} H: {}",
            st.plan(SHAPES[1].2, n).to_string(),
            st.plan(SHAPES[2].2, n)
        );
    }
    println!();
}

fn threads() {
    let ncpu = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    println!("== threading: dispatch overhead (empty tasks), microseconds ==");
    for t in [2usize, 4, 8, 16].into_iter().filter(|&t| t <= ncpu) {
        let reps = 2000;
        let t0 = Instant::now();
        for _ in 0..reps {
            std::thread::scope(|s| {
                for _ in 1..t {
                    s.spawn(|| core::hint::black_box(0));
                }
            });
        }
        let scope_us = t0.elapsed().as_secs_f64() * 1e6 / reps as f64;
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(t)
            .build()
            .unwrap();
        pool.install(|| {
            rayon::scope(|s| {
                for _ in 0..t {
                    s.spawn(|_| {});
                }
            })
        });
        let t0 = Instant::now();
        for _ in 0..reps {
            pool.install(|| {
                rayon::scope(|s| {
                    for _ in 1..t {
                        s.spawn(|_| {
                            core::hint::black_box(0);
                        });
                    }
                })
            });
        }
        let rayon_us = t0.elapsed().as_secs_f64() * 1e6 / reps as f64;
        // Cold: workers have gone to sleep (1 ms idle between dispatches).
        let mut cold = 0.0;
        for _ in 0..200 {
            std::thread::sleep(std::time::Duration::from_millis(1));
            let t0 = Instant::now();
            pool.install(|| {
                rayon::scope(|s| {
                    for _ in 1..t {
                        s.spawn(|_| {
                            core::hint::black_box(0);
                        });
                    }
                })
            });
            cold += t0.elapsed().as_secs_f64() * 1e6;
        }
        println!(
            "  {t:>2} threads: std::thread::scope {scope_us:7.2} us   rayon scope (pool) warm {rayon_us:6.2} us, cold {:6.2} us",
            cold / 200.0
        );
    }
    println!();
    println!("== threading: break-even (chain shape), microseconds per batch ==");
    let big = Batch::new(1 << 17);
    let st = Planner::new();
    print!("{:>8} {:>10}", "N", "1 thread");
    let tcounts: Vec<usize> = [2usize, 4, 8, 16]
        .into_iter()
        .filter(|&t| t <= ncpu)
        .collect();
    for t in &tcounts {
        print!(" {:>10}", format!("{t} threads"));
    }
    println!();
    let mut n = 128;
    while n <= 1 << 17 {
        let mut out = vec![[0u32; 8]; n];
        let b = Batch {
            cvs: big.cvs[..n].to_vec(),
            b0: big.b0[..n].to_vec(),
            b1: vec![],
            shared: big.shared.clone(),
            iv: big.iv,
        };
        let us = |p: &Planner, out: &mut [Cv]| {
            let reps = (2_000_000 / n).clamp(20, 20_000);
            let mut best = f64::MAX;
            for _ in 0..5 {
                let t0 = Instant::now();
                for _ in 0..reps {
                    b.run(p, 0, out);
                }
                best = best.min(t0.elapsed().as_secs_f64() * 1e6 / reps as f64);
            }
            best
        };
        print!("{n:>8} {:>10.2}", us(&st, &mut out));
        for &t in &tcounts {
            let p = Planner::new().threads(t).par_min_jobs(1);
            print!(" {:>10.2}", us(&p, &mut out));
        }
        println!();
        n *= 2;
    }
    println!();
}

fn calibrate_cmd() {
    let m = xmss_mt::sha256::CostModel::calibrate();
    println!("== calibrated cost model (paste into CostModel::zen4) ==");
    for k in Kernel::ALL {
        if let Some(c) = m.kernels[k as usize] {
            println!(
                "k[Kernel::{:?}.index()] = Some(KernelCost::new({:.1}, {:.1}, {:.1}, {:.1}));",
                k, c.base, c.cv_per_job, c.block_per_job, c.block_shared
            );
        }
    }
    println!();
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with("--"))
        .collect();
    let want = |s: &str| {
        if args.is_empty() {
            !matches!(s, "threads" | "calibrate")
        } else {
            args.iter().any(|a| a == s || a == "all")
        }
    };
    println!("cpu: {:?}\n", xmss_mt::sha256::cpu_features());
    if want("kernels") {
        kernels();
    }
    #[cfg(target_arch = "x86_64")]
    if want("soa") {
        soa::run();
    }
    if want("single") {
        single();
    }
    if want("planner") {
        planner();
    }
    if want("threads") {
        threads();
    }
    if want("calibrate") {
        calibrate_cmd();
    }
}
