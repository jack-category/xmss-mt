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

//! XMSS tweakable hash functions (RFC 8391 §5.1 with SHA-256, n = 32, and
//! SP 800-208 `PRF_keygen`), expressed as batches of SHA-256 compressions.
//!
//! Everything here works on 32-byte values as eight big-endian `u32` words
//! (the SHA-256 word order), so no byte swapping happens until encoding.
//!
//! | function | message | compressions |
//! |---|---|---|
//! | `PRF(SEED, ADRS)` | `toByte(3,32) ‖ SEED ‖ ADRS` | 1 (first block is a per-key midstate) |
//! | `PRF_keygen(SK_SEED, PUB_SEED ‖ ADRS)` | `toByte(4,32) ‖ SK_SEED ‖ PUB_SEED ‖ ADRS` | 2 (midstate; last block is constant padding) |
//! | `F(KEY, M)` | `toByte(0,32) ‖ KEY ‖ M` | 2 |
//! | `H(KEY, M)` | `toByte(1,32) ‖ KEY ‖ M` | 3 (last block is constant padding) |

use zeroize::Zeroize;

use crate::params::{N, WOTS_LEN, WOTS_LEN1};
use crate::sha256::{self, Block, BlockIn, BlockSchedule, Cv, CvIn, IV};

/// A 32-byte value as eight big-endian words.
pub type Node = [u32; 8];

/// An RFC 8391 hash address as eight words.
pub type Adrs = [u32; 8];

pub const ADRS_OTS: u32 = 0;
pub const ADRS_LTREE: u32 = 1;
pub const ADRS_HASHTREE: u32 = 2;

#[inline]
pub fn adrs_ots(layer: u32, tree: u64, ots: u32, chain: u32) -> Adrs {
    [
        layer,
        (tree >> 32) as u32,
        tree as u32,
        ADRS_OTS,
        ots,
        chain,
        0,
        0,
    ]
}

#[inline]
pub fn adrs_ltree(layer: u32, tree: u64, ltree: u32, height: u32, index: u32) -> Adrs {
    [
        layer,
        (tree >> 32) as u32,
        tree as u32,
        ADRS_LTREE,
        ltree,
        height,
        index,
        0,
    ]
}

#[inline]
pub fn adrs_hashtree(layer: u32, tree: u64, height: u32, index: u32) -> Adrs {
    [
        layer,
        (tree >> 32) as u32,
        tree as u32,
        ADRS_HASHTREE,
        0,
        height,
        index,
        0,
    ]
}

#[inline]
pub fn node_from_bytes(b: &[u8]) -> Node {
    sha256::cv_from_bytes(b[..N].try_into().unwrap())
}

#[inline]
pub fn node_to_bytes(n: &Node) -> [u8; N] {
    sha256::cv_to_bytes(n)
}

#[inline]
pub fn write_node(out: &mut [u8], n: &Node) {
    for (dst, w) in out[..N].as_chunks_mut::<4>().0.iter_mut().zip(n) {
        dst.copy_from_slice(&w.to_be_bytes());
    }
}

#[inline]
fn xor(a: &Node, b: &Node) -> Node {
    std::array::from_fn(|i| a[i] ^ b[i])
}

/// Final block of a 96-byte message (`prefix(64) ‖ x(32)`).
#[inline]
fn block_96(x: &Node) -> Block {
    let mut b = [0u32; 16];
    b[..8].copy_from_slice(x);
    b[8] = 0x8000_0000;
    b[15] = 96 * 8;
    b
}

/// Two 32-byte halves as one block.
#[inline]
fn block_pair(lo: &Node, hi: &Node) -> Block {
    let mut b = [0u32; 16];
    b[..8].copy_from_slice(lo);
    b[8..].copy_from_slice(hi);
    b
}

/// `toByte(tag, 32) ‖ key`.
#[inline]
fn block_tagged(tag: u32, key: &Node) -> Block {
    let mut b = [0u32; 16];
    b[7] = tag;
    b[8..].copy_from_slice(key);
    b
}

fn tagged_midstate(tag: u32, key: &Node) -> Cv {
    let mut cv = IV;
    sha256::compress(&mut cv, &[block_tagged(tag, key)]);
    cv
}

/// Public per-key hashing context: the PRF midstate over `PUB_SEED`.
#[derive(Clone)]
pub struct HashCtx {
    pub pub_seed: Node,
    prf_mid: Cv,
    pad128: BlockSchedule,
}

impl HashCtx {
    pub fn new(pub_seed: &Node) -> Self {
        let mut pad = [0u32; 16];
        pad[0] = 0x8000_0000;
        pad[15] = 128 * 8;
        HashCtx {
            pub_seed: *pub_seed,
            prf_mid: tagged_midstate(3, pub_seed),
            pad128: BlockSchedule::new(&pad),
        }
    }

    /// `out[i] = PRF(PUB_SEED, adrs[i])`.
    pub fn prf(&self, adrs: &[Adrs], out: &mut [Node], s: &mut Scratch) {
        s.b1.clear();
        s.b1.extend(adrs.iter().map(block_96));
        sha256::compress_batch(CvIn::Shared(&self.prf_mid), &[BlockIn::PerJob(&s.b1)], out);
    }

    /// `out[i] = RAND_HASH(left[i], right[i], PUB_SEED, adrs[i])`
    /// (RFC 8391 Algorithm 7). The keyAndMask word of `adrs` is ignored.
    pub fn rand_hash(
        &self,
        adrs: &[Adrs],
        left: &[Node],
        right: &[Node],
        out: &mut [Node],
        s: &mut Scratch,
    ) {
        let n = adrs.len();
        debug_assert!(left.len() == n && right.len() == n && out.len() == n);
        s.adrs.clear();
        for kam in 0..3 {
            s.adrs.extend(adrs.iter().map(|a| {
                let mut a = *a;
                a[7] = kam;
                a
            }));
        }
        s.prf_out.resize(3 * n, [0; 8]);
        let (adrs3, prf_out) = (&s.adrs, &mut s.prf_out);
        s.b1.clear();
        s.b1.extend(adrs3.iter().map(block_96));
        sha256::compress_batch(
            CvIn::Shared(&self.prf_mid),
            &[BlockIn::PerJob(&s.b1)],
            prf_out,
        );
        let (keys, rest) = prf_out.split_at(n);
        let (bm0, bm1) = rest.split_at(n);
        s.b1.clear();
        s.b2.clear();
        for i in 0..n {
            s.b1.push(block_tagged(1, &keys[i]));
            s.b2.push(block_pair(
                &xor(&left[i], &bm0[i]),
                &xor(&right[i], &bm1[i]),
            ));
        }
        sha256::compress_batch(
            CvIn::Shared(&IV),
            &[
                BlockIn::PerJob(&s.b1),
                BlockIn::PerJob(&s.b2),
                BlockIn::SharedScheduled(&self.pad128),
            ],
            out,
        );
    }

    /// One chain step with explicit addresses: `out[i] = F(KEY_i, vals[i] ^
    /// BM_i)` with `KEY_i, BM_i = PRF(PUB_SEED, adrs[i] with keyAndMask 0, 1)`.
    pub fn f(&self, adrs: &[Adrs], vals: &[Node], out: &mut [Node], s: &mut Scratch) {
        let n = adrs.len();
        s.b1.clear();
        for kam in 0..2 {
            s.b1.extend(adrs.iter().map(|a| {
                let mut a = *a;
                a[7] = kam;
                block_96(&a)
            }));
        }
        s.prf_out.resize(2 * n, [0; 8]);
        sha256::compress_batch(
            CvIn::Shared(&self.prf_mid),
            &[BlockIn::PerJob(&s.b1)],
            &mut s.prf_out,
        );
        let (keys, masks) = s.prf_out.split_at(n);
        s.b1.clear();
        s.b2.clear();
        for i in 0..n {
            s.b1.push(block_tagged(0, &keys[i]));
            s.b2.push(block_96(&xor(&vals[i], &masks[i])));
        }
        sha256::compress_batch(
            CvIn::Shared(&IV),
            &[BlockIn::PerJob(&s.b1), BlockIn::PerJob(&s.b2)],
            out,
        );
    }

    /// Advances WOTS+ chains (RFC 8391 Algorithm 2, batched).
    ///
    /// Chain `i` has OTS address `adrs[i]` (hash address and keyAndMask are
    /// ignored), currently holds `values[i]` at position `start[i]`, and is
    /// advanced by `steps[i]`. `capture(i, pos, value)` is called after
    /// every step with the chain's new position.
    pub fn chains(
        &self,
        adrs: &[Adrs],
        start: &[u8],
        steps: &[u8],
        values: &mut [Node],
        s: &mut Scratch,
        mut capture: impl FnMut(usize, u32, &Node),
    ) {
        // Chains are independent: run them in groups whose per-step buffers
        // stay cache-resident.
        let mut o = 0;
        while o < values.len() {
            let e = (o + CHAIN_GROUP).min(values.len());
            self.chains_group(
                &adrs[o..e],
                &start[o..e],
                &steps[o..e],
                &mut values[o..e],
                s,
                |i, p, v| capture(o + i, p, v),
            );
            o = e;
        }
    }

    fn chains_group(
        &self,
        adrs: &[Adrs],
        start: &[u8],
        steps: &[u8],
        values: &mut [Node],
        s: &mut Scratch,
        mut capture: impl FnMut(usize, u32, &Node),
    ) {
        let n = values.len();
        debug_assert!(adrs.len() == n && start.len() == n && steps.len() == n);
        // `b2` and `out` hold secret chain values: size them before use so
        // that growing them never frees an unwiped buffer.
        reserve_wiped(&mut s.b2, n);
        reserve_wiped(&mut s.out, n);
        let max = steps.iter().copied().max().unwrap_or(0);
        let mut act: Vec<u32> = Vec::with_capacity(n);
        for t in 0..max {
            act.clear();
            act.extend((0..n as u32).filter(|&i| steps[i as usize] > t));
            let a = act.len();
            s.b1.clear();
            for kam in 0..2 {
                s.b1.extend(act.iter().map(|&i| {
                    let mut ad = adrs[i as usize];
                    ad[6] = (start[i as usize] + t) as u32;
                    ad[7] = kam;
                    block_96(&ad)
                }));
            }
            s.prf_out.resize(2 * a, [0; 8]);
            sha256::compress_batch(
                CvIn::Shared(&self.prf_mid),
                &[BlockIn::PerJob(&s.b1)],
                &mut s.prf_out,
            );
            let (keys, masks) = s.prf_out.split_at(a);
            s.b1.clear();
            s.b2.clear();
            for (k, &i) in act.iter().enumerate() {
                s.b1.push(block_tagged(0, &keys[k]));
                s.b2.push(block_96(&xor(&values[i as usize], &masks[k])));
            }
            s.out.resize(a, [0; 8]);
            sha256::compress_batch(
                CvIn::Shared(&IV),
                &[BlockIn::PerJob(&s.b1), BlockIn::PerJob(&s.b2)],
                &mut s.out,
            );
            for (k, &i) in act.iter().enumerate() {
                let i = i as usize;
                values[i] = s.out[k];
                capture(i, (start[i] + t + 1) as u32, &values[i]);
            }
        }
        // Masked chain inputs and outputs below the published position are secret.
        s.b2.zeroize();
        s.out.zeroize();
    }
}

/// Secret per-key hashing context: midstates over `SK_SEED` (for
/// `PRF_keygen`) and `SK_PRF` (for the per-signature randomizer `r`).
/// Each midstate is as sensitive as its seed.
pub struct SecretCtx {
    keygen_mid: Cv,
    prf_mid: Cv,
}

impl Drop for SecretCtx {
    fn drop(&mut self) {
        self.keygen_mid.zeroize();
        self.prf_mid.zeroize();
    }
}

impl SecretCtx {
    pub fn new(sk_seed: &Node, sk_prf: &Node) -> Self {
        SecretCtx {
            keygen_mid: tagged_midstate(4, sk_seed),
            prf_mid: tagged_midstate(3, sk_prf),
        }
    }

    /// WOTS+ secret keys: `out[i] = PRF_keygen(SK_SEED, PUB_SEED ‖ adrs[i])`
    /// (SP 800-208). `adrs[i]` must have hash address and keyAndMask 0.
    pub fn wots_sk(&self, ctx: &HashCtx, adrs: &[Adrs], out: &mut [Node], s: &mut Scratch) {
        s.b1.clear();
        s.b1.extend(adrs.iter().map(|a| block_pair(&ctx.pub_seed, a)));
        sha256::compress_batch(
            CvIn::Shared(&self.keygen_mid),
            &[
                BlockIn::PerJob(&s.b1),
                BlockIn::SharedScheduled(&ctx.pad128),
            ],
            out,
        );
    }

    /// `r = PRF(SK_PRF, toByte(idx, 32))`.
    pub fn randomizer(&self, idx: u64) -> Node {
        let mut cv = self.prf_mid;
        sha256::compress(&mut cv, &[block_96(&idx_words(idx))]);
        cv
    }
}

/// `toByte(idx, 32)` as words.
#[inline]
fn idx_words(idx: u64) -> Node {
    [0, 0, 0, 0, 0, 0, (idx >> 32) as u32, idx as u32]
}

/// `H_msg(r ‖ root ‖ toByte(idx, 32), msg)
///  = SHA-256(toByte(2,32) ‖ r ‖ root ‖ toByte(idx,32) ‖ msg)`.
pub fn hash_message(r: &Node, root: &Node, idx: u64, msg: &[u8]) -> Node {
    let mut cv = IV;
    sha256::compress(
        &mut cv,
        &[block_tagged(2, r), block_pair(root, &idx_words(idx))],
    );
    let full = msg.len() / 64 * 64;
    sha256::compress_bytes(&mut cv, &msg[..full]);
    let rest = &msg[full..];
    let mut tail = [0u8; 128];
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] = 0x80;
    let tail_len = if rest.len() < 56 { 64 } else { 128 };
    let bits = ((msg.len() as u64) + 128) * 8;
    tail[tail_len - 8..tail_len].copy_from_slice(&bits.to_be_bytes());
    sha256::compress_bytes(&mut cv, &tail[..tail_len]);
    cv
}

/// WOTS+ chain positions of a signature over the 32-byte digest `m`:
/// 64 message nibbles (high nibble first) followed by 3 checksum digits.
pub fn wots_digits(m: &Node) -> [u8; WOTS_LEN] {
    let mut d = [0u8; WOTS_LEN];
    for (i, w) in m.iter().enumerate() {
        for j in 0..8 {
            d[i * 8 + j] = ((w >> (28 - 4 * j)) & 15) as u8;
        }
    }
    let csum: u32 = d[..WOTS_LEN1].iter().map(|&x| 15 - x as u32).sum();
    // csum << 4 as two bytes, base-16: its three high nibbles are csum's three nibbles.
    d[64] = ((csum >> 8) & 15) as u8;
    d[65] = ((csum >> 4) & 15) as u8;
    d[66] = (csum & 15) as u8;
    d
}

/// Chains processed together per step (bounded so the step's block
/// buffers stay in L2).
const CHAIN_GROUP: usize = 512;

/// Ensures `v` can hold `n` elements without reallocating, wiping (not
/// just freeing) the old buffer if it has to grow.
fn reserve_wiped<T: Zeroize>(v: &mut Vec<T>, n: usize) {
    if v.capacity() < n {
        v.zeroize();
        *v = Vec::with_capacity(n);
    }
}

/// Reusable buffers for the batch hash calls.
#[derive(Default)]
pub struct Scratch {
    adrs: Vec<Adrs>,
    b1: Vec<Block>,
    b2: Vec<Block>,
    prf_out: Vec<Node>,
    out: Vec<Node>,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        self.b1.zeroize();
        self.b2.zeroize();
        self.prf_out.zeroize();
        self.out.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digits_checksum() {
        // All-zero digest: csum = 64 * 15 = 960 = 0x3c0.
        let d = wots_digits(&[0; 8]);
        assert!(d[..64].iter().all(|&x| x == 0));
        assert_eq!(&d[64..], &[3, 12, 0]);
        // All-0xf digest: csum = 0.
        let d = wots_digits(&[u32::MAX; 8]);
        assert!(d[..64].iter().all(|&x| x == 15));
        assert_eq!(&d[64..], &[0, 0, 0]);
    }

    #[test]
    fn hash_message_matches_oneshot() {
        let r = [1, 2, 3, 4, 5, 6, 7, 8];
        let root = [9, 10, 11, 12, 13, 14, 15, 16];
        for len in [0usize, 1, 55, 56, 63, 64, 65, 119, 120, 1000] {
            let msg: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let mut buf = vec![0u8; 128];
            buf[31] = 2;
            write_node(&mut buf[32..], &r);
            write_node(&mut buf[64..], &root);
            buf[120..128].copy_from_slice(&0x1234_5678_9abcu64.to_be_bytes());
            buf.extend_from_slice(&msg);
            let want = sha256::sha256(&buf);
            assert_eq!(
                node_to_bytes(&hash_message(&r, &root, 0x1234_5678_9abc, &msg)),
                want,
                "len {len}"
            );
        }
    }
}

impl HashCtx {
    /// The PRF midstate over `PUB_SEED` (public).
    pub fn prf_midstate(&self) -> &Cv {
        &self.prf_mid
    }

    /// The constant padding block of 128-byte messages, pre-scheduled.
    pub(crate) fn pad128(&self) -> &BlockSchedule {
        &self.pad128
    }
}

/// Batches spanning several keys: every job carries the PRF midstate of
/// its key's `PUB_SEED` (`mids[key[i]]`), so verifications of signatures
/// from different signers can share SHA-256 lanes.
pub mod multi {
    use super::*;

    /// `out[i] = RAND_HASH(left[i], right[i], PUB_SEED_{key[i]}, adrs[i])`.
    pub fn rand_hash(
        mids: &[Cv],
        pad128: &BlockSchedule,
        key: &[u32],
        adrs: &[Adrs],
        left: &[Node],
        right: &[Node],
        out: &mut [Node],
        s: &mut Scratch,
    ) {
        let n = adrs.len();
        let mut cvs = Vec::with_capacity(3 * n);
        s.b1.clear();
        for kam in 0..3 {
            for i in 0..n {
                let mut a = adrs[i];
                a[7] = kam;
                s.b1.push(block_96(&a));
                cvs.push(mids[key[i] as usize]);
            }
        }
        s.prf_out.resize(3 * n, [0; 8]);
        sha256::compress_batch(
            CvIn::PerJob(&cvs),
            &[BlockIn::PerJob(&s.b1)],
            &mut s.prf_out,
        );
        let (keys, rest) = s.prf_out.split_at(n);
        let (bm0, bm1) = rest.split_at(n);
        s.b1.clear();
        s.b2.clear();
        for i in 0..n {
            s.b1.push(block_tagged(1, &keys[i]));
            s.b2.push(block_pair(
                &xor(&left[i], &bm0[i]),
                &xor(&right[i], &bm1[i]),
            ));
        }
        sha256::compress_batch(
            CvIn::Shared(&IV),
            &[
                BlockIn::PerJob(&s.b1),
                BlockIn::PerJob(&s.b2),
                BlockIn::SharedScheduled(pad128),
            ],
            out,
        );
    }

    /// Ragged WOTS+ chains across keys; see [`HashCtx::chains`].
    pub fn chains(
        mids: &[Cv],
        key: &[u32],
        adrs: &[Adrs],
        start: &[u8],
        steps: &[u8],
        values: &mut [Node],
        s: &mut Scratch,
    ) {
        let mut o = 0;
        while o < values.len() {
            let e = (o + CHAIN_GROUP).min(values.len());
            chains_group(
                mids,
                &key[o..e],
                &adrs[o..e],
                &start[o..e],
                &steps[o..e],
                &mut values[o..e],
                s,
            );
            o = e;
        }
    }

    fn chains_group(
        mids: &[Cv],
        key: &[u32],
        adrs: &[Adrs],
        start: &[u8],
        steps: &[u8],
        values: &mut [Node],
        s: &mut Scratch,
    ) {
        let n = values.len();
        let max = steps.iter().copied().max().unwrap_or(0);
        let mut act: Vec<u32> = Vec::with_capacity(n);
        let mut cvs: Vec<Cv> = Vec::with_capacity(2 * n);
        for t in 0..max {
            act.clear();
            act.extend((0..n as u32).filter(|&i| steps[i as usize] > t));
            let a = act.len();
            s.b1.clear();
            cvs.clear();
            for kam in 0..2 {
                for &i in &act {
                    let i = i as usize;
                    let mut ad = adrs[i];
                    ad[6] = (start[i] + t) as u32;
                    ad[7] = kam;
                    s.b1.push(block_96(&ad));
                    cvs.push(mids[key[i] as usize]);
                }
            }
            s.prf_out.resize(2 * a, [0; 8]);
            sha256::compress_batch(
                CvIn::PerJob(&cvs),
                &[BlockIn::PerJob(&s.b1)],
                &mut s.prf_out,
            );
            let (keys, masks) = s.prf_out.split_at(a);
            s.b1.clear();
            s.b2.clear();
            for (k, &i) in act.iter().enumerate() {
                s.b1.push(block_tagged(0, &keys[k]));
                s.b2.push(block_96(&xor(&values[i as usize], &masks[k])));
            }
            s.out.resize(a, [0; 8]);
            sha256::compress_batch(
                CvIn::Shared(&IV),
                &[BlockIn::PerJob(&s.b1), BlockIn::PerJob(&s.b2)],
                &mut s.out,
            );
            for (k, &i) in act.iter().enumerate() {
                values[i as usize] = s.out[k];
            }
        }
    }
}
