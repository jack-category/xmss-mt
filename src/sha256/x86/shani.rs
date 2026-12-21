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

//! SHA-NI kernels: 1..=4 independent streams interleaved in one
//! instruction stream.
//!
//! On Zen4 `sha256rnds2` has 4-cycle latency and a throughput of 1/cycle,
//! so a single stream is latency-bound (32 dependent `rnds2` = 128 cycles
//! per block) and 4 streams are needed to approach the throughput limit.
//! The SHA instructions are legacy-SSE encoded (xmm0-15 only, `rnds2`
//! reads xmm0 implicitly), which bounds how many streams fit in registers.

use core::arch::x86_64::*;

use crate::sha256::{Block, BlockSchedule, BlockSrc, Cv, Jobs, K};

/// One stream's state in SHA-NI layout: `[ABEF, CDGH]`.
type St = [__m128i; 2];

#[inline]
#[target_feature(enable = "sha,sse4.1")]
fn load_state(cv: &Cv) -> St {
    let p = cv.as_ptr();
    // SAFETY: cv is 8 words; both 16-byte loads are in bounds.
    let (abcd, efgh) = unsafe { (_mm_loadu_si128(p.cast()), _mm_loadu_si128(p.add(4).cast())) };
    let badc = _mm_shuffle_epi32::<0xB1>(abcd);
    let hgfe = _mm_shuffle_epi32::<0x1B>(efgh);
    [
        _mm_alignr_epi8::<8>(badc, hgfe),
        _mm_blend_epi16::<0xF0>(hgfe, badc),
    ]
}

#[inline]
#[target_feature(enable = "sha,sse4.1")]
fn store_state(s: &St, cv: &mut Cv) {
    let abef = _mm_shuffle_epi32::<0x1B>(s[0]);
    let cdgh = _mm_shuffle_epi32::<0xB1>(s[1]);
    let abcd = _mm_blend_epi16::<0xF0>(abef, cdgh);
    let efgh = _mm_alignr_epi8::<8>(cdgh, abef);
    let p = cv.as_mut_ptr();
    // SAFETY: cv is 8 words; both 16-byte stores are in bounds.
    unsafe {
        _mm_storeu_si128(p.cast(), abcd);
        _mm_storeu_si128(p.add(4).cast(), efgh);
    }
}

#[inline]
#[target_feature(enable = "sha,sse4.1")]
fn load_block(b: &Block) -> [__m128i; 4] {
    let p = b.as_ptr();
    // SAFETY: b is 16 words; four 16-byte loads are in bounds.
    core::array::from_fn(|i| unsafe { _mm_loadu_si128(p.add(4 * i).cast()) })
}

#[inline]
#[target_feature(enable = "sha,sse4.1")]
fn k4<const G: usize>() -> __m128i {
    _mm_set_epi32(
        K[4 * G + 3] as i32,
        K[4 * G + 2] as i32,
        K[4 * G + 1] as i32,
        K[4 * G] as i32,
    )
}

/// Rounds `4G..4G+4` for every stream; for `G >= 4` first extends the
/// schedule (`m[G mod 4]` becomes `W[4G..4G+4]`).
#[inline]
#[target_feature(enable = "sha,sse4.1")]
fn group<const S: usize, const G: usize>(st: &mut [St; S], m: &mut [[__m128i; 4]; S]) {
    if G >= 4 {
        for mi in m.iter_mut() {
            let x = _mm_sha256msg1_epu32(mi[G % 4], mi[(G + 1) % 4]);
            let x = _mm_add_epi32(x, _mm_alignr_epi8::<4>(mi[(G + 3) % 4], mi[(G + 2) % 4]));
            mi[G % 4] = _mm_sha256msg2_epu32(x, mi[(G + 3) % 4]);
        }
    }
    let k = k4::<G>();
    let mut msg = [_mm_setzero_si128(); S];
    for i in 0..S {
        msg[i] = _mm_add_epi32(m[i][G % 4], k);
        st[i][1] = _mm_sha256rnds2_epu32(st[i][1], st[i][0], msg[i]);
    }
    for i in 0..S {
        st[i][0] = _mm_sha256rnds2_epu32(st[i][0], st[i][1], _mm_shuffle_epi32::<0x0E>(msg[i]));
    }
}

/// Rounds `4G..4G+4` for every stream from a shared, pre-expanded schedule.
#[inline]
#[target_feature(enable = "sha,sse4.1")]
fn group_wk<const S: usize, const G: usize>(st: &mut [St; S], sched: &BlockSchedule) {
    // SAFETY: wk has 64 words and 4G + 4 <= 64.
    let msg = unsafe { _mm_loadu_si128(sched.wk.as_ptr().add(4 * G).cast()) };
    for s in st.iter_mut() {
        s[1] = _mm_sha256rnds2_epu32(s[1], s[0], msg);
    }
    let hi = _mm_shuffle_epi32::<0x0E>(msg);
    for s in st.iter_mut() {
        s[0] = _mm_sha256rnds2_epu32(s[0], s[1], hi);
    }
}

macro_rules! seq16 {
    ($f:ident::<$s:ident>, $($a:expr),*) => {
        $f::<$s, 0>($($a),*); $f::<$s, 1>($($a),*); $f::<$s, 2>($($a),*); $f::<$s, 3>($($a),*);
        $f::<$s, 4>($($a),*); $f::<$s, 5>($($a),*); $f::<$s, 6>($($a),*); $f::<$s, 7>($($a),*);
        $f::<$s, 8>($($a),*); $f::<$s, 9>($($a),*); $f::<$s, 10>($($a),*); $f::<$s, 11>($($a),*);
        $f::<$s, 12>($($a),*); $f::<$s, 13>($($a),*); $f::<$s, 14>($($a),*); $f::<$s, 15>($($a),*);
    };
}

/// Compresses one block per stream (`w[i]` = W[0..16] of stream `i`).
#[inline]
#[target_feature(enable = "sha,sse4.1")]
fn compress_streams<const S: usize>(st: &mut [St; S], w: &[[__m128i; 4]; S]) {
    let save = *st;
    let mut m = *w;
    seq16!(group::<S>, st, &mut m);
    for i in 0..S {
        st[i][0] = _mm_add_epi32(st[i][0], save[i][0]);
        st[i][1] = _mm_add_epi32(st[i][1], save[i][1]);
    }
}

/// Compresses the same pre-scheduled block into every stream.
#[inline]
#[target_feature(enable = "sha,sse4.1")]
fn compress_streams_wk<const S: usize>(st: &mut [St; S], sched: &BlockSchedule) {
    let save = *st;
    seq16!(group_wk::<S>, st, sched);
    for i in 0..S {
        st[i][0] = _mm_add_epi32(st[i][0], save[i][0]);
        st[i][1] = _mm_add_epi32(st[i][1], save[i][1]);
    }
}

/// Single-stream compression of one block.
#[target_feature(enable = "sha,sse4.1")]
pub fn compress1(cv: &mut Cv, block: &Block) {
    let mut st = [load_state(cv)];
    compress_streams::<1>(&mut st, &[load_block(block)]);
    store_state(&st[0], cv);
}

/// Single-stream compression of raw message bytes (`data.len() % 64 ==
/// 0`), byte-swapping on load. Used by the one-shot hash.
#[target_feature(enable = "sha,sse4.1")]
pub fn compress_bytes(cv: &mut Cv, data: &[u8]) {
    let bswap = _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
    let mut st = [load_state(cv)];
    for chunk in data.as_chunks::<64>().0 {
        let p = chunk.as_ptr();
        // SAFETY: chunk is 64 bytes; four 16-byte loads are in bounds.
        let w = core::array::from_fn(|i| {
            _mm_shuffle_epi8(unsafe { _mm_loadu_si128(p.add(16 * i).cast()) }, bswap)
        });
        compress_streams::<1>(&mut st, &[w]);
    }
    store_state(&st[0], cv);
}

#[inline]
#[target_feature(enable = "sha,sse4.1")]
fn batch_impl<const S: usize>(jobs: &Jobs<'_>, start: usize, out: &mut [Cv]) {
    let n = out.len();
    debug_assert!(n >= 1 && n <= S);
    let job = |i: usize| start + i.min(n - 1);
    let mut st: [St; S] = core::array::from_fn(|i| load_state(jobs.cv(job(i))));
    for b in jobs.blocks {
        match *b {
            BlockSrc::Shared(sched) => compress_streams_wk::<S>(&mut st, sched),
            BlockSrc::PerJob(blocks) => {
                let w = core::array::from_fn(|i| load_block(&blocks[job(i)]));
                compress_streams::<S>(&mut st, &w);
            }
        }
    }
    for (o, s) in out.iter_mut().zip(&st) {
        store_state(s, o);
    }
}

/// AoS batch driver for `S` streams: jobs `start..start + out.len()`,
/// `out.len() <= S` (missing streams recompute the last job).
#[target_feature(enable = "sha,sse4.1")]
pub(crate) fn batch<const S: usize>(jobs: &Jobs<'_>, start: usize, out: &mut [Cv]) {
    batch_impl::<S>(jobs, start, out)
}

/// As [`batch`], compiled with AVX-512VL so that values not feeding SHA
/// instructions can live in xmm16-31 (SHA-NI is legacy-encoded and can
/// only address xmm0-15), which removes most spills for S >= 3.
#[target_feature(enable = "sha,sse4.1,avx512f,avx512vl")]
pub(crate) fn batch_vl<const S: usize>(jobs: &Jobs<'_>, start: usize, out: &mut [Cv]) {
    batch_impl::<S>(jobs, start, out)
}
