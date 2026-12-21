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

//! Lane-width-generic AVX-512 SHA-256 core, instantiated for zmm (16
//! lanes), ymm (8 lanes, AVX-512VL) and xmm (4 lanes, AVX-512VL).
//!
//! Per round: 6 `vprord` (Σ0, Σ1), 4 `vpternlogd` (two 3-way XORs, Ch,
//! Maj), 7 `vpaddd` (one with a broadcast round constant) = 17 ops.
//! Per schedule word: 6 shift/rotate (σ0, σ1), 2 `vpternlogd`, 3 `vpaddd`
//! = 11 ops. A 64-round compression with schedule is 1624 vector ops;
//! with a shared (pre-scheduled, broadcast) block 1096. See
//! docs/BATCH_HASH.md for the port analysis.
//!
//! Two structural choices come from measurements on Zen4:
//! * **N interleaved states.** One SHA-256 state is a serial chain whose
//!   rounds each need 6 rotates on the 2 shift-capable pipes, so a single
//!   state cannot keep the machine busy within the out-of-order window
//!   (the FP scheduler fills with ops waiting on the chain). Interleaving
//!   N = 2 independent states round by round roughly halves that.
//! * **Compact code.** Rounds 0-15 are unrolled; rounds 16-63 are a
//!   3-iteration loop over one 16-round body (the rolling schedule window
//!   index and the rotating register roles repeat with period 16 / 8), and
//!   shared-block rounds loop over an 8-round body. Fully unrolled bodies
//!   (4000+ instructions for N = 2) thrash the op cache.
//!
//! Every helper is a small `#[inline] #[target_feature]` function, which
//! LLVM inlines into callers with the same features. The compression
//! bodies are expanded by macro so that the batch drivers get them inline
//! regardless of size heuristics, keeping state in registers across blocks.

/// Expands to `f::<N, 0>(args); ... f::<N, 15>(args);`.
macro_rules! seq16 {
    ($f:ident::<$n:ident>, $($a:expr),*) => {
        $f::<$n, 0>($($a),*); $f::<$n, 1>($($a),*); $f::<$n, 2>($($a),*); $f::<$n, 3>($($a),*);
        $f::<$n, 4>($($a),*); $f::<$n, 5>($($a),*); $f::<$n, 6>($($a),*); $f::<$n, 7>($($a),*);
        $f::<$n, 8>($($a),*); $f::<$n, 9>($($a),*); $f::<$n, 10>($($a),*); $f::<$n, 11>($($a),*);
        $f::<$n, 12>($($a),*); $f::<$n, 13>($($a),*); $f::<$n, 14>($($a),*); $f::<$n, 15>($($a),*);
    };
}
pub(crate) use seq16;

/// Expands to `f::<N, 0>(args); ... f::<N, 7>(args);`.
macro_rules! seq8 {
    ($f:ident::<$n:ident>, $($a:expr),*) => {
        $f::<$n, 0>($($a),*); $f::<$n, 1>($($a),*); $f::<$n, 2>($($a),*); $f::<$n, 3>($($a),*);
        $f::<$n, 4>($($a),*); $f::<$n, 5>($($a),*); $f::<$n, 6>($($a),*); $f::<$n, 7>($($a),*);
    };
}
pub(crate) use seq8;

/// Generates the SHA-256 core for one vector width inside the invoking
/// module. The module must define, with the same target features:
/// `load_blocks(&[Block; LANES]) -> [V; 16]`, `load_cvs(&[Cv; LANES]) ->
/// [V; 8]` and `store_cvs(&[V; 8], &mut [Cv; LANES])` (AoS <-> SoA
/// transposes).
macro_rules! sha256_simd {
    (
        feature = $feat:literal,
        V = $V:ty,
        add = $add:ident,
        ror = $ror:ident,
        srli = $srli:ident,
        tern = $tern:ident,
        set1 = $set1:ident $(,)?
    ) => {
        use crate::sha256::x86::simd::{seq8, seq16};
        use crate::sha256::{Block, BlockSchedule, BlockSrc, Cv, CvIn, Jobs, K};

        /// One vector of `LANES` u32 lanes; lane `j` belongs to job `j`.
        pub type V = $V;
        /// Jobs per vector.
        pub const LANES: usize = core::mem::size_of::<$V>() / 4;

        #[inline]
        #[target_feature(enable = $feat)]
        fn add(a: V, b: V) -> V {
            $add(a, b)
        }
        #[inline]
        #[target_feature(enable = $feat)]
        fn splat(x: u32) -> V {
            $set1(x as i32)
        }
        #[inline]
        #[target_feature(enable = $feat)]
        fn bsig0(x: V) -> V {
            $tern::<0x96>($ror::<2>(x), $ror::<13>(x), $ror::<22>(x))
        }
        #[inline]
        #[target_feature(enable = $feat)]
        fn bsig1(x: V) -> V {
            $tern::<0x96>($ror::<6>(x), $ror::<11>(x), $ror::<25>(x))
        }
        #[inline]
        #[target_feature(enable = $feat)]
        fn ssig0(x: V) -> V {
            $tern::<0x96>($ror::<7>(x), $ror::<18>(x), $srli::<3>(x))
        }
        #[inline]
        #[target_feature(enable = $feat)]
        fn ssig1(x: V) -> V {
            $tern::<0x96>($ror::<17>(x), $ror::<19>(x), $srli::<10>(x))
        }

        /// Round with role offset `T mod 8`. The eight working variables
        /// live in fixed slots of `s`; their roles rotate by one slot per
        /// round (a = s[-T mod 8]), so no register moves are needed.
        #[inline]
        #[target_feature(enable = $feat)]
        fn round<const T: usize>(s: &mut [V; 8], wk: V) {
            let i = |k: usize| (k + 8 - T % 8) % 8;
            let (a, b, c, d) = (s[i(0)], s[i(1)], s[i(2)], s[i(3)]);
            let (e, f, g, h) = (s[i(4)], s[i(5)], s[i(6)], s[i(7)]);
            // Ch = 0xCA, Maj = 0xE8 (operand order a, b, c).
            let t1 = add(add(add(h, wk), $tern::<0xCA>(e, f, g)), bsig1(e));
            s[i(3)] = add(d, t1);
            s[i(7)] = add(t1, add(bsig0(a), $tern::<0xE8>(a, b, c)));
        }

        /// Rolling-window schedule step for word position `T mod 16`
        /// (rounds 16..64): `w[T]` becomes the next schedule word.
        #[inline]
        #[target_feature(enable = $feat)]
        fn sched<const T: usize>(w: &mut [V; 16]) {
            w[T % 16] = add(
                add(ssig1(w[(T + 14) % 16]), w[(T + 9) % 16]),
                add(ssig0(w[(T + 1) % 16]), w[T % 16]),
            );
        }

        /// Rounds 0..16 (message words as given, constant K).
        #[inline]
        #[target_feature(enable = $feat)]
        fn step_first<const N: usize, const T: usize>(s: &mut [[V; 8]; N], w: &[[V; 16]; N]) {
            let k = splat(K[T]);
            for i in 0..N {
                round::<T>(&mut s[i], add(w[i][T], k));
            }
        }

        /// Round `16j + T` for j in 1..4: schedule step then round.
        #[inline]
        #[target_feature(enable = $feat)]
        fn step_sched<const N: usize, const T: usize>(
            s: &mut [[V; 8]; N],
            w: &mut [[V; 16]; N],
            k: &[u32; 16],
        ) {
            for i in 0..N {
                sched::<T>(&mut w[i]);
            }
            let k = splat(k[T]);
            for i in 0..N {
                round::<T>(&mut s[i], add(w[i][T], k));
            }
        }

        /// Round `8j + T` with a broadcast `W + K` input.
        #[inline]
        #[target_feature(enable = $feat)]
        fn step_wk<const N: usize, const T: usize>(s: &mut [[V; 8]; N], wk: &[u32; 8]) {
            let x = splat(wk[T]);
            for i in 0..N {
                round::<T>(&mut s[i], x);
            }
        }

        /// Round `8j + T` with per-lane `W + K` inputs (precomputed).
        #[inline]
        #[target_feature(enable = $feat)]
        fn step_pre<const N: usize, const T: usize>(s: &mut [[V; 8]; N], wk: &[V]) {
            round::<T>(&mut s[0], wk[T]);
        }

        /// Schedule word `16j + T` (j >= 1) with K folded in, to memory.
        #[inline]
        #[target_feature(enable = $feat)]
        fn expand_step<const N: usize, const T: usize>(
            w: &mut [V; 16],
            out: &mut [V],
            k: &[u32; 16],
        ) {
            sched::<T>(w);
            out[T] = add(w[T], splat(k[T]));
        }

        #[inline]
        #[target_feature(enable = $feat)]
        fn feed_forward(state: &mut [V; 8], s: &[V; 8]) {
            for i in 0..8 {
                state[i] = add(state[i], s[i]);
            }
        }

        #[inline]
        #[target_feature(enable = $feat)]
        fn k16(j: usize) -> &'static [u32; 16] {
            K[16 * j..16 * j + 16].try_into().unwrap()
        }

        // The `*_body!` macros expand a whole compression in place, so the
        // drivers get it inline regardless of LLVM's size heuristics.
        macro_rules! compress_body {
            ($n:ident, $state:expr, $block:expr) => {{
                let state: &mut [[V; 8]; $n] = $state;
                let mut w: [[V; 16]; $n] = *$block;
                let mut s: [[V; 8]; $n] = *state;
                seq16!(step_first::<$n>, &mut s, &w);
                for j in 1..4 {
                    let k = k16(j);
                    seq16!(step_sched::<$n>, &mut s, &mut w, k);
                }
                for i in 0..$n {
                    feed_forward(&mut state[i], &s[i]);
                }
            }};
        }
        macro_rules! compress_shared_body {
            ($n:ident, $state:expr, $sched:expr) => {{
                let state: &mut [[V; 8]; $n] = $state;
                let sched: &BlockSchedule = $sched;
                let mut s: [[V; 8]; $n] = *state;
                for j in 0..8 {
                    let wk: &[u32; 8] = sched.wk[8 * j..8 * j + 8].try_into().unwrap();
                    seq8!(step_wk::<$n>, &mut s, wk);
                }
                for i in 0..$n {
                    feed_forward(&mut state[i], &s[i]);
                }
            }};
        }
        macro_rules! compress_pre_body {
            ($state:expr, $block:expr) => {{
                let state: &mut [V; 8] = $state;
                let mut w: [V; 16] = *$block;
                let mut wk = [splat(0); 64];
                for t in 0..16 {
                    wk[t] = add(w[t], splat(K[t]));
                }
                for j in 1..4 {
                    let k = k16(j);
                    const ONE: usize = 1;
                    seq16!(expand_step::<ONE>, &mut w, &mut wk[16 * j..16 * j + 16], k);
                }
                // Keep the expanded schedule in memory (rounds use folded
                // loads) instead of letting LLVM juggle 64 live vectors.
                core::hint::black_box(&mut wk);
                let mut s = [*state];
                for j in 0..8 {
                    const ONE: usize = 1;
                    seq8!(step_pre::<ONE>, &mut s, &wk[8 * j..8 * j + 8]);
                }
                feed_forward(state, &s[0]);
            }};
        }

        /// Compresses one block per lane (`block[i]` = word `W[i]` of every
        /// lane) into `state` (`state[i]` = word `i` of every lane's CV).
        #[inline]
        #[target_feature(enable = $feat)]
        pub fn compress(state: &mut [V; 8], block: &[V; 16]) {
            const ONE: usize = 1;
            let st: &mut [[V; 8]; 1] = core::array::from_mut(state);
            compress_body!(ONE, st, core::array::from_ref(block))
        }

        /// Compresses `N` independent groups of lanes, interleaved round by
        /// round for instruction-level parallelism (N = 2 is the sweet spot
        /// on Zen4; larger N spills).
        #[inline]
        #[target_feature(enable = $feat)]
        pub fn compress_n<const N: usize>(state: &mut [[V; 8]; N], block: &[[V; 16]; N]) {
            compress_body!(N, state, block)
        }

        /// As [`compress`], but expands the whole `W[0..64] + K` schedule
        /// to memory first, then runs the rounds (comparison variant).
        #[inline]
        #[target_feature(enable = $feat)]
        pub fn compress_pre(state: &mut [V; 8], block: &[V; 16]) {
            compress_pre_body!(state, block)
        }

        /// Compresses the same block into every lane, using its pre-expanded
        /// schedule (64 broadcast round inputs, no per-lane schedule work).
        #[inline]
        #[target_feature(enable = $feat)]
        pub fn compress_shared(state: &mut [V; 8], sched: &BlockSchedule) {
            const ONE: usize = 1;
            compress_shared_body!(ONE, core::array::from_mut(state), sched)
        }

        /// [`compress_shared`] for `N` interleaved groups.
        #[inline]
        #[target_feature(enable = $feat)]
        pub fn compress_shared_n<const N: usize>(state: &mut [[V; 8]; N], sched: &BlockSchedule) {
            compress_shared_body!(N, state, sched)
        }

        /// Broadcasts one CV into all lanes.
        #[inline]
        #[target_feature(enable = $feat)]
        pub fn splat_cv(cv: &Cv) -> [V; 8] {
            core::array::from_fn(|i| splat(cv[i]))
        }

        /// Broadcasts one block into all lanes.
        #[inline]
        #[target_feature(enable = $feat)]
        pub fn splat_block(block: &Block) -> [V; 16] {
            core::array::from_fn(|i| splat(block[i]))
        }

        /// Broadcasts a word into all lanes.
        #[inline]
        #[target_feature(enable = $feat)]
        pub fn splat_word(x: u32) -> V {
            splat(x)
        }

        /// Jobs `[g * LANES, (g + 1) * LANES)` of `s`, clipped to its length.
        fn group<T>(s: &[T], g: usize) -> &[T] {
            &s[(g * LANES).min(s.len())..((g + 1) * LANES).min(s.len())]
        }

        #[inline]
        #[target_feature(enable = $feat)]
        fn load_cvs_partial(cvs: &[Cv]) -> [V; 8] {
            match <&[Cv; LANES]>::try_from(cvs) {
                Ok(full) => load_cvs(full),
                Err(_) => {
                    let mut buf = [[0u32; 8]; LANES];
                    buf[..cvs.len()].copy_from_slice(cvs);
                    load_cvs(&buf)
                }
            }
        }

        #[inline]
        #[target_feature(enable = $feat)]
        fn load_blocks_partial(blocks: &[Block]) -> [V; 16] {
            match <&[Block; LANES]>::try_from(blocks) {
                Ok(full) => load_blocks(full),
                Err(_) => {
                    let mut buf = [[0u32; 16]; LANES];
                    buf[..blocks.len()].copy_from_slice(blocks);
                    load_blocks(&buf)
                }
            }
        }

        #[inline]
        #[target_feature(enable = $feat)]
        fn store_cvs_partial(s: &[V; 8], out: &mut [Cv]) {
            match <&mut [Cv; LANES]>::try_from(&mut *out) {
                Ok(full) => store_cvs(s, full),
                Err(_) => {
                    let mut buf = [[0u32; 8]; LANES];
                    store_cvs(s, &mut buf);
                    let n = out.len();
                    out.copy_from_slice(&buf[..n]);
                }
            }
        }

        /// AoS batch driver for `N` interleaved groups: jobs `start..start +
        /// out.len()` (at most `N * LANES`; missing lanes are computed on
        /// zeros and discarded). `PRE` (N = 1 only) selects the
        /// precomputed-schedule variant.
        #[target_feature(enable = $feat)]
        pub(crate) fn batch<const N: usize, const PRE: bool>(
            jobs: &Jobs<'_>,
            start: usize,
            out: &mut [Cv],
        ) {
            let n = out.len();
            debug_assert!(n <= N * LANES && (!PRE || N == 1));
            let mut s: [[V; 8]; N] = match jobs.cv {
                CvIn::Shared(c) => [splat_cv(c); N],
                CvIn::PerJob(cvs) => {
                    let cvs = &cvs[start..start + n];
                    core::array::from_fn(|g| load_cvs_partial(group(cvs, g)))
                }
            };
            for b in jobs.blocks {
                match *b {
                    BlockSrc::Shared(sched) => compress_shared_body!(N, &mut s, sched),
                    BlockSrc::PerJob(blocks) => {
                        let blocks = &blocks[start..start + n];
                        let w: [[V; 16]; N] =
                            core::array::from_fn(|g| load_blocks_partial(group(blocks, g)));
                        if PRE {
                            compress_pre_body!(&mut s[0], &w[0])
                        } else {
                            compress_body!(N, &mut s, &w)
                        }
                    }
                }
            }
            for g in 0..N {
                let lo = (g * LANES).min(n);
                let hi = ((g + 1) * LANES).min(n);
                if lo < hi {
                    store_cvs_partial(&s[g], &mut out[lo..hi]);
                }
            }
        }
    };
}
pub(crate) use sha256_simd;
