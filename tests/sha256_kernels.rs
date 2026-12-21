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

//! Every batch kernel (forced via `Planner::only`) against the `sha2` crate,
//! over all shared/per-job combinations of CV and blocks, B = 0..=3 (and
//! 4), and many batch sizes. Kernels the host CPU lacks are skipped.

use sha2::digest::generic_array::GenericArray;
use xmss_mt::sha256::{
    Block, BlockIn, BlockSchedule, Cv, CvIn, Kernel, MAX_BLOCKS, Planner, block_to_bytes,
    compress_batch,
};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u32 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        (z ^ (z >> 31)) as u32
    }
    fn cv(&mut self) -> Cv {
        core::array::from_fn(|_| self.next())
    }
    fn block(&mut self) -> Block {
        core::array::from_fn(|_| self.next())
    }
}

fn sha2_compress(cv: &mut Cv, block: &Block) {
    let bytes = block_to_bytes(block);
    sha2::compress256(cv, &[*GenericArray::from_slice(&bytes)]);
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    Shared,
    Scheduled,
    PerJob,
}

/// Random inputs for one batch shape.
struct Case {
    n: usize,
    shared_cv: Cv,
    cvs: Vec<Cv>,
    cv_per_job: bool,
    kinds: Vec<Kind>,
    shared: Vec<Block>,
    scheds: Vec<BlockSchedule>,
    per_job: Vec<Vec<Block>>,
}

impl Case {
    fn new(rng: &mut Rng, n: usize, cv_per_job: bool, kinds: &[Kind]) -> Self {
        let shared: Vec<Block> = kinds.iter().map(|_| rng.block()).collect();
        Case {
            n,
            shared_cv: rng.cv(),
            cvs: (0..n).map(|_| rng.cv()).collect(),
            cv_per_job,
            kinds: kinds.to_vec(),
            scheds: shared.iter().map(BlockSchedule::new).collect(),
            shared,
            per_job: kinds
                .iter()
                .map(|_| (0..n).map(|_| rng.block()).collect())
                .collect(),
        }
    }

    fn inputs(&self) -> (CvIn<'_>, Vec<BlockIn<'_>>) {
        let cv = if self.cv_per_job {
            CvIn::PerJob(&self.cvs)
        } else {
            CvIn::Shared(&self.shared_cv)
        };
        let blocks = self
            .kinds
            .iter()
            .enumerate()
            .map(|(i, k)| match k {
                Kind::Shared => BlockIn::Shared(&self.shared[i]),
                Kind::Scheduled => BlockIn::SharedScheduled(&self.scheds[i]),
                Kind::PerJob => BlockIn::PerJob(&self.per_job[i]),
            })
            .collect();
        (cv, blocks)
    }

    fn expected(&self) -> Vec<Cv> {
        (0..self.n)
            .map(|j| {
                let mut cv = if self.cv_per_job {
                    self.cvs[j]
                } else {
                    self.shared_cv
                };
                for (i, k) in self.kinds.iter().enumerate() {
                    let b = match k {
                        Kind::Shared | Kind::Scheduled => &self.shared[i],
                        Kind::PerJob => &self.per_job[i][j],
                    };
                    sha2_compress(&mut cv, b);
                }
                cv
            })
            .collect()
    }

    fn check(&self, planner: &Planner, what: &str) {
        let (cv, blocks) = self.inputs();
        let mut out = vec![[0xdeadbeef; 8]; self.n];
        planner.compress_batch(cv, &blocks, &mut out);
        let exp = self.expected();
        if out != exp {
            let j = out.iter().zip(&exp).position(|(a, b)| a != b).unwrap();
            panic!(
                "{what}: mismatch at job {j} of n={} (cv_per_job={}, blocks={:?})",
                self.n, self.cv_per_job, self.kinds
            );
        }
    }
}

fn patterns(max_b: usize) -> Vec<Vec<Kind>> {
    let mut all = vec![vec![]];
    let mut cur: Vec<Vec<Kind>> = vec![vec![]];
    for _ in 0..max_b {
        let mut next = Vec::new();
        for p in &cur {
            for k in [Kind::Shared, Kind::Scheduled, Kind::PerJob] {
                let mut q = p.clone();
                q.push(k);
                next.push(q);
            }
        }
        all.extend(next.iter().cloned());
        cur = next;
    }
    all
}

fn sizes() -> Vec<usize> {
    let mut v: Vec<usize> = (0..=40).collect();
    v.extend([47, 48, 49, 63, 64, 65, 67, 100, 134, 301]);
    v
}

fn forced_planners() -> Vec<(Kernel, Planner)> {
    let mut v = Vec::new();
    for k in Kernel::ALL {
        match Planner::only(k) {
            Some(p) => v.push((k, p)),
            None => eprintln!("skipping {} (not supported by this CPU)", k.name()),
        }
    }
    v
}

#[test]
fn sha256_every_kernel_every_shape() {
    let planners = forced_planners();
    let mut rng = Rng(1);
    for cv_per_job in [false, true] {
        for pat in patterns(3) {
            for n in sizes() {
                let case = Case::new(&mut rng, n, cv_per_job, &pat);
                for (k, p) in &planners {
                    case.check(p, k.name());
                }
            }
        }
    }
}

#[test]
fn sha256_every_kernel_n_0_to_100() {
    let planners = forced_planners();
    let mut rng = Rng(2);
    for (cv_per_job, pat) in [
        (true, vec![Kind::PerJob]),
        (false, vec![Kind::PerJob]),
        (false, vec![Kind::PerJob, Kind::Shared]),
        (false, vec![Kind::PerJob, Kind::PerJob, Kind::Shared]),
    ] {
        for n in 0..=100 {
            let case = Case::new(&mut rng, n, cv_per_job, &pat);
            for (k, p) in &planners {
                case.check(p, k.name());
            }
        }
    }
}

#[test]
fn sha256_max_blocks() {
    let planners = forced_planners();
    let mut rng = Rng(3);
    let pat = [Kind::PerJob, Kind::Shared, Kind::PerJob, Kind::Scheduled];
    assert_eq!(pat.len(), MAX_BLOCKS);
    for n in [1, 5, 16, 33] {
        let case = Case::new(&mut rng, n, true, &pat);
        for (k, p) in &planners {
            case.check(p, k.name());
        }
    }
}

#[test]
fn sha256_default_and_mixed_planners() {
    let mut rng = Rng(4);
    let mixed = [
        vec![Kernel::Zmm16, Kernel::ShaNi2, Kernel::ShaNi1],
        vec![Kernel::Ymm8, Kernel::ShaNi4, Kernel::Scalar],
        vec![Kernel::Xmm4, Kernel::ShaNi3],
        vec![Kernel::Zmm16Pre, Kernel::Ymm8],
        vec![Kernel::Zmm32, Kernel::Ymm16, Kernel::ShaNi1],
    ];
    for pat in patterns(2) {
        for cv_per_job in [false, true] {
            for n in [1, 2, 3, 5, 12, 17, 34, 67, 134, 1000] {
                let case = Case::new(&mut rng, n, cv_per_job, &pat);
                case.check(Planner::global(), "global");
                for ks in &mixed {
                    case.check(&Planner::new().restrict(ks), "restricted");
                }
            }
        }
    }
}

#[test]
fn sha256_large_batches_threaded() {
    let mut rng = Rng(5);
    for n in [4096, 100_003] {
        let case = Case::new(&mut rng, n, true, &[Kind::PerJob, Kind::Shared]);
        case.check(&Planner::new(), "single-thread");
        case.check(&Planner::new().threads(4).par_min_jobs(1), "4 threads");
        case.check(&Planner::new().threads(3).par_min_jobs(100), "3 threads");
    }
    // Threading with tiny batches and odd sizes.
    for n in [1, 15, 17, 33, 100] {
        let case = Case::new(&mut rng, n, false, &[Kind::PerJob]);
        case.check(
            &Planner::new().threads(8).par_min_jobs(1),
            "8 threads small",
        );
    }
}

#[test]
fn sha256_free_function_and_zero_blocks() {
    let mut rng = Rng(6);
    let cvs: Vec<Cv> = (0..20).map(|_| rng.cv()).collect();
    let mut out = vec![[0; 8]; 20];
    compress_batch(CvIn::PerJob(&cvs), &[], &mut out);
    assert_eq!(out, cvs);
    let shared = rng.cv();
    compress_batch(CvIn::Shared(&shared), &[], &mut out);
    assert!(out.iter().all(|c| *c == shared));
    let mut empty: Vec<Cv> = vec![];
    compress_batch(CvIn::PerJob(&[]), &[BlockIn::PerJob(&[])], &mut empty);
}

#[test]
#[should_panic]
fn sha256_length_mismatch_panics() {
    let blocks = vec![[0u32; 16]; 3];
    let mut out = vec![[0u32; 8]; 4];
    compress_batch(
        CvIn::Shared(&xmss_mt::sha256::IV),
        &[BlockIn::PerJob(&blocks)],
        &mut out,
    );
}
