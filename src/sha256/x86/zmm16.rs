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

//! 16-lane SHA-256 on zmm registers (AVX-512F).
//!
//! # SoA usage (fused kernels)
//! State is `[V; 8]` (`state[i]` holds word `i` of 16 independent CVs, lane
//! `j` = job `j`); a message block is `[V; 16]` (`w[i]` = word `W[i]` of
//! all 16 blocks). All functions here are safe `#[target_feature(enable =
//! "avx512f")]` functions marked `#[inline]`: call them from your own
//! `#[target_feature(enable = "avx512f")]` function and they inline, so
//! state stays in registers.
//!
//! One state is latency-bound (~11 cycles/round on Zen4, ~62 cyc/lane per
//! compression); run **two independent groups** through [`compress_n::<2>`]
//! for throughput (~59 cyc/lane, 32 chains per call). Typical WOTS chain
//! step with the PRF/KEY part pre-hashed into `cv_after_key` (a per-lane
//! midstate):
//!
//! ```ignore
//! #[target_feature(enable = "avx512f")]
//! fn chain_steps(cv_after_key: &[[V; 8]; 2], x: &mut [[V; 8]; 2], s: u32, e: u32) {
//!     for step in s..e {
//!         let mut w = [[splat_word(0); 16]; 2];
//!         for g in 0..2 {
//!             w[g][..8].copy_from_slice(&xor_bitmask(&x[g], step)); // M ^ BM
//!             w[g][8] = splat_word(0x8000_0000);                     // padding
//!             w[g][15] = splat_word(768);                            // 96-byte msg
//!         }
//!         let mut st = *cv_after_key;
//!         compress_n::<2>(&mut st, &w);
//!         *x = st;
//!     }
//! }
//! ```
//! Use [`load_blocks`]/[`load_cvs`]/[`store_cvs`] to move between AoS and
//! SoA at the edges, [`splat_cv`]/[`splat_word`] for shared values, and
//! [`compress_shared`] for a block identical in every lane.

use core::arch::x86_64::*;

super::simd::sha256_simd! {
    feature = "avx512f",
    V = __m512i,
    add = _mm512_add_epi32,
    ror = _mm512_ror_epi32,
    srli = _mm512_srli_epi32,
    tern = _mm512_ternarylogic_epi32,
    set1 = _mm512_set1_epi32,
}

/// 4x4 transpose inside every 128-bit lane: `out[m]` lane `L` dword `q` =
/// `a[q]` lane `L` dword `m`.
#[inline]
#[target_feature(enable = "avx512f")]
fn tr4_lanes(a: [V; 4]) -> [V; 4] {
    let t0 = _mm512_unpacklo_epi32(a[0], a[1]);
    let t1 = _mm512_unpackhi_epi32(a[0], a[1]);
    let t2 = _mm512_unpacklo_epi32(a[2], a[3]);
    let t3 = _mm512_unpackhi_epi32(a[2], a[3]);
    [
        _mm512_unpacklo_epi64(t0, t2),
        _mm512_unpackhi_epi64(t0, t2),
        _mm512_unpacklo_epi64(t1, t3),
        _mm512_unpackhi_epi64(t1, t3),
    ]
}

/// AoS -> SoA for 16 message blocks (16x16 transpose, 64 shuffles).
#[inline]
#[target_feature(enable = "avx512f")]
pub fn load_blocks(blocks: &[Block; 16]) -> [V; 16] {
    let p = blocks.as_ptr();
    // SAFETY: each `Block` is 64 contiguous bytes inside `blocks`.
    let r: [V; 16] = core::array::from_fn(|j| unsafe { _mm512_loadu_si512(p.add(j).cast()) });
    // u[4k+m] lane L dword q = job (4k+q) word (4L+m).
    let mut u = [splat(0); 16];
    for k in 0..4 {
        u[4 * k..4 * k + 4].copy_from_slice(&tr4_lanes([
            r[4 * k],
            r[4 * k + 1],
            r[4 * k + 2],
            r[4 * k + 3],
        ]));
    }
    let mut w = [splat(0); 16];
    for m in 0..4 {
        let v0 = _mm512_shuffle_i32x4::<0x44>(u[m], u[4 + m]);
        let v1 = _mm512_shuffle_i32x4::<0xEE>(u[m], u[4 + m]);
        let v2 = _mm512_shuffle_i32x4::<0x44>(u[8 + m], u[12 + m]);
        let v3 = _mm512_shuffle_i32x4::<0xEE>(u[8 + m], u[12 + m]);
        w[m] = _mm512_shuffle_i32x4::<0x88>(v0, v2);
        w[4 + m] = _mm512_shuffle_i32x4::<0xDD>(v0, v2);
        w[8 + m] = _mm512_shuffle_i32x4::<0x88>(v1, v3);
        w[12 + m] = _mm512_shuffle_i32x4::<0xDD>(v1, v3);
    }
    w
}

/// AoS -> SoA for 16 chaining values (32 shuffles).
#[inline]
#[target_feature(enable = "avx512f")]
pub fn load_cvs(cvs: &[Cv; 16]) -> [V; 8] {
    let p = cvs.as_ptr();
    // SAFETY: rows j (even) cover cvs[j] and cvs[j + 1], 64 bytes in bounds.
    let row = |j: usize| unsafe { _mm512_loadu_si512(p.add(j).cast()) };
    let mut u = [splat(0); 4]; // lane k = job (4k+m) words 0..3
    let mut v = [splat(0); 4]; // lane k = job (4k+m) words 4..7
    for m in [0, 2] {
        let (r0, r1, r2, r3) = (row(m), row(4 + m), row(8 + m), row(12 + m));
        let a = _mm512_shuffle_i32x4::<0x88>(r0, r1);
        let b = _mm512_shuffle_i32x4::<0x88>(r2, r3);
        u[m] = _mm512_shuffle_i32x4::<0x88>(a, b);
        u[m + 1] = _mm512_shuffle_i32x4::<0xDD>(a, b);
        let a = _mm512_shuffle_i32x4::<0xDD>(r0, r1);
        let b = _mm512_shuffle_i32x4::<0xDD>(r2, r3);
        v[m] = _mm512_shuffle_i32x4::<0x88>(a, b);
        v[m + 1] = _mm512_shuffle_i32x4::<0xDD>(a, b);
    }
    let lo = tr4_lanes(u);
    let hi = tr4_lanes(v);
    [lo[0], lo[1], lo[2], lo[3], hi[0], hi[1], hi[2], hi[3]]
}

/// SoA -> AoS for 16 chaining values (32 shuffles).
#[inline]
#[target_feature(enable = "avx512f")]
pub fn store_cvs(s: &[V; 8], out: &mut [Cv; 16]) {
    let u = tr4_lanes([s[0], s[1], s[2], s[3]]); // u[m] lane L = job (4L+m) words 0..3
    let v = tr4_lanes([s[4], s[5], s[6], s[7]]); // v[m] lane L = job (4L+m) words 4..7
    let p = out.as_mut_ptr();
    for m in [0, 2] {
        let p0 = _mm512_shuffle_i32x4::<0x44>(u[m], v[m]);
        let q0 = _mm512_shuffle_i32x4::<0xEE>(u[m], v[m]);
        let p1 = _mm512_shuffle_i32x4::<0x44>(u[m + 1], v[m + 1]);
        let q1 = _mm512_shuffle_i32x4::<0xEE>(u[m + 1], v[m + 1]);
        let rows = [
            (m, _mm512_shuffle_i32x4::<0x88>(p0, p1)),
            (4 + m, _mm512_shuffle_i32x4::<0xDD>(p0, p1)),
            (8 + m, _mm512_shuffle_i32x4::<0x88>(q0, q1)),
            (12 + m, _mm512_shuffle_i32x4::<0xDD>(q0, q1)),
        ];
        for (j, r) in rows {
            // SAFETY: j is even and <= 14, so out[j..j + 2] (64 bytes) is in bounds.
            unsafe { _mm512_storeu_si512(p.add(j).cast(), r) };
        }
    }
}
