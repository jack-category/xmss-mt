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

//! 8-lane SHA-256 on ymm registers (AVX-512VL: `vprord`/`vpternlogd` on
//! 256-bit vectors). Same SoA interface as [`super::zmm16`], with `V =
//! __m256i` and the features `avx512f,avx512vl`.

use core::arch::x86_64::*;

super::simd::sha256_simd! {
    feature = "avx512f,avx512vl",
    V = __m256i,
    add = _mm256_add_epi32,
    ror = _mm256_ror_epi32,
    srli = _mm256_srli_epi32,
    tern = _mm256_ternarylogic_epi32,
    set1 = _mm256_set1_epi32,
}

/// 4x4 transpose inside each 128-bit lane.
#[inline]
#[target_feature(enable = "avx512f,avx512vl")]
fn tr4_lanes(a: [V; 4]) -> [V; 4] {
    let t0 = _mm256_unpacklo_epi32(a[0], a[1]);
    let t1 = _mm256_unpackhi_epi32(a[0], a[1]);
    let t2 = _mm256_unpacklo_epi32(a[2], a[3]);
    let t3 = _mm256_unpackhi_epi32(a[2], a[3]);
    [
        _mm256_unpacklo_epi64(t0, t2),
        _mm256_unpackhi_epi64(t0, t2),
        _mm256_unpacklo_epi64(t1, t3),
        _mm256_unpackhi_epi64(t1, t3),
    ]
}

/// 8x8 dword transpose (24 shuffles).
#[inline]
#[target_feature(enable = "avx512f,avx512vl")]
fn tr8(r: [V; 8]) -> [V; 8] {
    let u = tr4_lanes([r[0], r[1], r[2], r[3]]);
    let v = tr4_lanes([r[4], r[5], r[6], r[7]]);
    let mut out = [splat(0); 8];
    for m in 0..4 {
        out[m] = _mm256_permute2x128_si256::<0x20>(u[m], v[m]);
        out[4 + m] = _mm256_permute2x128_si256::<0x31>(u[m], v[m]);
    }
    out
}

/// AoS -> SoA for 8 message blocks.
#[inline]
#[target_feature(enable = "avx512f,avx512vl")]
pub fn load_blocks(blocks: &[Block; 8]) -> [V; 16] {
    let p = blocks.as_ptr() as *const u32;
    // SAFETY: offsets 16j and 16j + 8 address 32 in-bounds bytes of blocks[j].
    let lo = tr8(core::array::from_fn(|j| unsafe {
        _mm256_loadu_si256(p.add(16 * j).cast())
    }));
    let hi = tr8(core::array::from_fn(|j| unsafe {
        _mm256_loadu_si256(p.add(16 * j + 8).cast())
    }));
    core::array::from_fn(|i| if i < 8 { lo[i] } else { hi[i - 8] })
}

/// AoS -> SoA for 8 chaining values.
#[inline]
#[target_feature(enable = "avx512f,avx512vl")]
pub fn load_cvs(cvs: &[Cv; 8]) -> [V; 8] {
    let p = cvs.as_ptr();
    // SAFETY: each Cv is 32 in-bounds bytes.
    tr8(core::array::from_fn(|j| unsafe {
        _mm256_loadu_si256(p.add(j).cast())
    }))
}

/// SoA -> AoS for 8 chaining values.
#[inline]
#[target_feature(enable = "avx512f,avx512vl")]
pub fn store_cvs(s: &[V; 8], out: &mut [Cv; 8]) {
    let rows = tr8(*s);
    let p = out.as_mut_ptr();
    for (j, r) in rows.into_iter().enumerate() {
        // SAFETY: out[j] is 32 in-bounds bytes.
        unsafe { _mm256_storeu_si256(p.add(j).cast(), r) };
    }
}
