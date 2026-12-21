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

//! 4-lane SHA-256 on xmm registers (AVX-512VL). Same SoA interface as
//! [`super::zmm16`], with `V = __m128i` and the features
//! `avx512f,avx512vl`.

use core::arch::x86_64::*;

super::simd::sha256_simd! {
    feature = "avx512f,avx512vl",
    V = __m128i,
    add = _mm_add_epi32,
    ror = _mm_ror_epi32,
    srli = _mm_srli_epi32,
    tern = _mm_ternarylogic_epi32,
    set1 = _mm_set1_epi32,
}

/// 4x4 dword transpose (8 shuffles).
#[inline]
#[target_feature(enable = "avx512f,avx512vl")]
fn tr4(a: [V; 4]) -> [V; 4] {
    let t0 = _mm_unpacklo_epi32(a[0], a[1]);
    let t1 = _mm_unpackhi_epi32(a[0], a[1]);
    let t2 = _mm_unpacklo_epi32(a[2], a[3]);
    let t3 = _mm_unpackhi_epi32(a[2], a[3]);
    [
        _mm_unpacklo_epi64(t0, t2),
        _mm_unpackhi_epi64(t0, t2),
        _mm_unpacklo_epi64(t1, t3),
        _mm_unpackhi_epi64(t1, t3),
    ]
}

/// AoS -> SoA for 4 message blocks.
#[inline]
#[target_feature(enable = "avx512f,avx512vl")]
pub fn load_blocks(blocks: &[Block; 4]) -> [V; 16] {
    let p = blocks.as_ptr() as *const u32;
    let mut w = [splat(0); 16];
    for k in 0..4 {
        // SAFETY: offset 16q + 4k addresses 16 in-bounds bytes of blocks[q].
        let t = tr4(core::array::from_fn(|q| unsafe {
            _mm_loadu_si128(p.add(16 * q + 4 * k).cast())
        }));
        w[4 * k..4 * k + 4].copy_from_slice(&t);
    }
    w
}

/// AoS -> SoA for 4 chaining values.
#[inline]
#[target_feature(enable = "avx512f,avx512vl")]
pub fn load_cvs(cvs: &[Cv; 4]) -> [V; 8] {
    let p = cvs.as_ptr() as *const u32;
    // SAFETY: offset 8q + 4h addresses 16 in-bounds bytes of cvs[q].
    let lo = tr4(core::array::from_fn(|q| unsafe {
        _mm_loadu_si128(p.add(8 * q).cast())
    }));
    let hi = tr4(core::array::from_fn(|q| unsafe {
        _mm_loadu_si128(p.add(8 * q + 4).cast())
    }));
    [lo[0], lo[1], lo[2], lo[3], hi[0], hi[1], hi[2], hi[3]]
}

/// SoA -> AoS for 4 chaining values.
#[inline]
#[target_feature(enable = "avx512f,avx512vl")]
pub fn store_cvs(s: &[V; 8], out: &mut [Cv; 4]) {
    let lo = tr4([s[0], s[1], s[2], s[3]]);
    let hi = tr4([s[4], s[5], s[6], s[7]]);
    let p = out.as_mut_ptr() as *mut u32;
    for q in 0..4 {
        // SAFETY: offsets 8q and 8q + 4 address 16 in-bounds bytes of out[q].
        unsafe {
            _mm_storeu_si128(p.add(8 * q).cast(), lo[q]);
            _mm_storeu_si128(p.add(8 * q + 4).cast(), hi[q]);
        }
    }
}
