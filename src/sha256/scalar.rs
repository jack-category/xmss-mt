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

//! Portable scalar SHA-256 compression: the reference implementation and
//! the fallback on CPUs without SHA-NI / AVX-512.

use super::{Block, BlockSrc, Cv, Jobs, K};

#[inline(always)]
fn bsig0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}
#[inline(always)]
fn bsig1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}
#[inline(always)]
fn ssig0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}
#[inline(always)]
fn ssig1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

/// Full message schedule plus round constants: `W[t] + K[t]`.
pub fn schedule_wk(block: &Block) -> [u32; 64] {
    let mut w = [0u32; 64];
    w[..16].copy_from_slice(block);
    for t in 16..64 {
        w[t] = ssig1(w[t - 2])
            .wrapping_add(w[t - 7])
            .wrapping_add(ssig0(w[t - 15]))
            .wrapping_add(w[t - 16]);
    }
    for t in 0..64 {
        w[t] = w[t].wrapping_add(K[t]);
    }
    w
}

/// Compresses one block given its `W[t] + K[t]` schedule.
#[inline]
pub fn compress_wk(cv: &mut Cv, wk: &[u32; 64]) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *cv;
    for &x in wk {
        let t1 = h
            .wrapping_add(bsig1(e))
            .wrapping_add((e & f) ^ (!e & g))
            .wrapping_add(x);
        let t2 = bsig0(a).wrapping_add((a & b) ^ (a & c) ^ (b & c));
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (s, v) in cv.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

/// Compresses one block into `cv`.
pub fn compress_block(cv: &mut Cv, block: &Block) {
    compress_wk(cv, &schedule_wk(block));
}

/// Batch driver: jobs `start..start + out.len()`, one at a time.
pub(crate) fn batch(jobs: &Jobs<'_>, start: usize, out: &mut [Cv]) {
    for (i, o) in out.iter_mut().enumerate() {
        let j = start + i;
        let mut cv = *jobs.cv(j);
        for b in jobs.blocks {
            match b {
                BlockSrc::Shared(s) => compress_wk(&mut cv, &s.wk),
                BlockSrc::PerJob(s) => compress_block(&mut cv, &s[j]),
            }
        }
        *o = cv;
    }
}
