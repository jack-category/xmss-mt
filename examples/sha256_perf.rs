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

//! Runs one kernel in a tight loop, for `perf stat` / `perf record`:
//!   taskset -c 2 perf stat -e cycles,instructions \
//!       target/release/examples/sha256_perf <what> [iterations]
//! what:
//!   soa-<z|y|x><N>[-shared|-pre]   SoA core, N interleaved states (N = 1..4)
//!                                  e.g. soa-z2, soa-y2-shared, soa-z1-pre
//!   <kernel>-<prf|chain>           AoS kernel via a forced planner, e.g.
//!                                  zmm-x32-chain, shani-x3-prf
//! Iterations count compression calls (SoA) or kernel calls (AoS).

use xmss_mt::sha256::{Block, BlockIn, BlockSchedule, Cv, CvIn, Kernel, Planner};

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512vl")]
fn soa(what: &str, iters: u64) -> usize {
    use xmss_mt::sha256::x86::{xmm4, ymm8, zmm16};
    let mut parts = what[4..].splitn(2, '-');
    let head = parts.next().unwrap();
    let variant = parts.next().unwrap_or("");
    let n: usize = head[1..].parse().unwrap();
    let cv: Cv = core::array::from_fn(|i| i as u32 * 0x01010101);
    let blk: Block = core::array::from_fn(|i| i as u32 * 0x9e3779b9);
    let sched = BlockSchedule::new(&blk);
    macro_rules! go {
        ($m:ident, $n:literal) => {{
            let mut st: [[$m::V; 8]; $n] =
                core::array::from_fn(|i| $m::splat_cv(&core::array::from_fn(|j| cv[j] ^ i as u32)));
            let w: [[$m::V; 16]; $n] = core::array::from_fn(|i| {
                $m::splat_block(&core::array::from_fn(|j| blk[j] ^ i as u32))
            });
            for _ in 0..iters {
                match variant {
                    "shared" => $m::compress_shared_n::<$n>(&mut st, core::hint::black_box(&sched)),
                    "pre" => $m::compress_pre(&mut st[0], core::hint::black_box(&w[0])),
                    _ => $m::compress_n::<$n>(&mut st, core::hint::black_box(&w)),
                }
            }
            core::hint::black_box(st);
            $m::LANES * $n
        }};
    }
    match (&head[..1], n) {
        ("z", 1) => go!(zmm16, 1),
        ("z", 2) => go!(zmm16, 2),
        ("z", 3) => go!(zmm16, 3),
        ("z", 4) => go!(zmm16, 4),
        ("y", 1) => go!(ymm8, 1),
        ("y", 2) => go!(ymm8, 2),
        ("y", 3) => go!(ymm8, 3),
        ("y", 4) => go!(ymm8, 4),
        ("x", 1) => go!(xmm4, 1),
        ("x", 2) => go!(xmm4, 2),
        _ => panic!("bad soa spec {what}"),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let what = args.get(1).map(String::as_str).unwrap_or("soa-z1");
    let iters: u64 = args
        .get(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(1_000_000);
    if what.starts_with("soa-") {
        #[cfg(target_arch = "x86_64")]
        {
            assert!(
                xmss_mt::sha256::Kernel::Ymm8.is_supported(),
                "needs AVX-512VL"
            );
            // SAFETY: AVX-512F/VL support asserted above.
            let lanes = unsafe { soa(what, iters) };
            println!("{what}: {iters} calls x {lanes} lanes");
        }
        return;
    }
    let (kname, shape) = what.rsplit_once('-').expect("<kernel>-<prf|chain>");
    let k = Kernel::ALL
        .into_iter()
        .find(|k| k.name() == kname)
        .expect("unknown kernel");
    let p = Planner::only(k).expect("unsupported kernel");
    let n = k.lanes() * 16;
    let cvs: Vec<Cv> = (0..n)
        .map(|j| core::array::from_fn(|i| (i * 31 + j) as u32))
        .collect();
    let blocks: Vec<Block> = (0..n)
        .map(|j| core::array::from_fn(|i| (i * 17 + j * 5) as u32))
        .collect();
    let mut out = vec![[0u32; 8]; n];
    let cv = if shape == "chain" {
        CvIn::PerJob(&cvs)
    } else {
        CvIn::Shared(&cvs[0])
    };
    let calls = iters / 16;
    for _ in 0..calls {
        p.compress_batch(cv, &[BlockIn::PerJob(&blocks)], &mut out);
        core::hint::black_box(&mut out);
    }
    println!("{what}: {} calls x {} lanes", calls * 16, k.lanes());
}
