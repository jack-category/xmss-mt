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

//! The public SoA level (`x86::{zmm16, ymm8, xmm4}`) against the scalar
//! reference: transposes, N-way interleaved compression, shared blocks,
//! the precomputed-schedule variant and broadcast helpers.
#![cfg(target_arch = "x86_64")]

use xmss_mt::sha256::{Block, BlockSchedule, Cv, Kernel, scalar};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 32) as u32
    }
}

macro_rules! soa_test {
    ($test:ident, $m:ident, $feat:literal, $kernel:expr) => {
        #[target_feature(enable = $feat)]
        fn run_width(rng: &mut Rng) {
            use xmss_mt::sha256::x86::$m;
            const L: usize = $m::LANES;
            macro_rules! with_n {
                ($n:literal) => {{
                    let cvs: Vec<Cv> = (0..$n * L)
                        .map(|_| core::array::from_fn(|_| rng.next()))
                        .collect();
                    let blocks: Vec<Block> = (0..$n * L)
                        .map(|_| core::array::from_fn(|_| rng.next()))
                        .collect();
                    let shared: Block = core::array::from_fn(|_| rng.next());
                    let sched = BlockSchedule::new(&shared);
                    let mut st: [[$m::V; 8]; $n] = core::array::from_fn(|g| {
                        $m::load_cvs(cvs[g * L..(g + 1) * L].try_into().unwrap())
                    });
                    let w: [[$m::V; 16]; $n] = core::array::from_fn(|g| {
                        $m::load_blocks(blocks[g * L..(g + 1) * L].try_into().unwrap())
                    });
                    // Round trip through the transposes.
                    for g in 0..$n {
                        let mut back = [[0u32; 8]; L];
                        $m::store_cvs(&st[g], &mut back);
                        assert_eq!(&back[..], &cvs[g * L..(g + 1) * L]);
                    }
                    $m::compress_n::<$n>(&mut st, &w);
                    $m::compress_shared_n::<$n>(&mut st, &sched);
                    for g in 0..$n {
                        let mut out = [[0u32; 8]; L];
                        $m::store_cvs(&st[g], &mut out);
                        for j in 0..L {
                            let mut want = cvs[g * L + j];
                            scalar::compress_block(&mut want, &blocks[g * L + j]);
                            scalar::compress_block(&mut want, &shared);
                            assert_eq!(out[j], want, "N={} group {g} lane {j}", $n);
                        }
                    }
                }};
            }
            with_n!(1);
            with_n!(2);
            with_n!(3);

            // Single-state entry points and broadcast helpers.
            let cv: Cv = core::array::from_fn(|_| rng.next());
            let blocks: Vec<Block> = (0..L)
                .map(|_| core::array::from_fn(|_| rng.next()))
                .collect();
            let w = $m::load_blocks(blocks[..].try_into().unwrap());
            let mut a = $m::splat_cv(&cv);
            let mut b = a;
            $m::compress(&mut a, &w);
            $m::compress_pre(&mut b, &w);
            let shared: Block = core::array::from_fn(|_| rng.next());
            let mut c = a;
            $m::compress(&mut c, &$m::splat_block(&shared));
            $m::compress_shared(&mut a, &BlockSchedule::new(&shared));
            let (mut oa, mut ob, mut oc) = ([[0u32; 8]; L], [[0u32; 8]; L], [[0u32; 8]; L]);
            $m::store_cvs(&a, &mut oa);
            $m::store_cvs(&b, &mut ob);
            $m::store_cvs(&c, &mut oc);
            assert_eq!(oa, oc);
            for j in 0..L {
                let mut want = cv;
                scalar::compress_block(&mut want, &blocks[j]);
                assert_eq!(ob[j], want, "compress_pre lane {j}");
                scalar::compress_block(&mut want, &shared);
                assert_eq!(oa[j], want, "compress + compress_shared lane {j}");
            }
            let x = $m::splat_word(0x1234_5678);
            let mut ox = [[0u32; 8]; L];
            $m::store_cvs(&[x; 8], &mut ox);
            assert!(ox.iter().all(|c| c.iter().all(|&v| v == 0x1234_5678)));
        }

        #[test]
        fn $test() {
            if !$kernel.is_supported() {
                eprintln!("skipping: CPU lacks {}", $feat);
                return;
            }
            let mut rng = Rng(42);
            for _ in 0..20 {
                // SAFETY: feature support checked above.
                unsafe { run_width(&mut rng) };
            }
        }
    };
}

mod zmm {
    use super::*;
    soa_test!(sha256_soa_zmm16, zmm16, "avx512f", Kernel::Zmm16);
}
mod ymm {
    use super::*;
    soa_test!(sha256_soa_ymm8, ymm8, "avx512f,avx512vl", Kernel::Ymm8);
}
mod xmm {
    use super::*;
    soa_test!(sha256_soa_xmm4, xmm4, "avx512f,avx512vl", Kernel::Xmm4);
}
