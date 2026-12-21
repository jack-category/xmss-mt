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

//! WOTS+ (RFC 8391 §3.1) with SP 800-208 secret-key derivation, batched.

use zeroize::Zeroize;

use crate::hash::{Adrs, HashCtx, Node, Scratch, SecretCtx, adrs_ots, wots_digits};
use crate::params::{W, WOTS_LEN};

/// Chain addresses for `count` consecutive leaves (OTS keys) of one subtree,
/// leaf-major: entry `l * WOTS_LEN + i` is chain `i` of leaf `first + l`.
pub fn leaf_chain_adrs(layer: u32, tree: u64, first: u32, count: u32) -> Vec<Adrs> {
    let mut v = Vec::with_capacity(count as usize * WOTS_LEN);
    for l in 0..count {
        for i in 0..WOTS_LEN as u32 {
            v.push(adrs_ots(layer, tree, first + l, i));
        }
    }
    v
}

/// WOTS+ public keys of `count` consecutive leaves, leaf-major
/// (`count * WOTS_LEN` values). `capture(leaf_offset, chain, pos, value)`
/// sees every chain value, from the secret key (pos 0) to the public key
/// element (pos 15).
pub fn public_keys(
    ctx: &HashCtx,
    sctx: &SecretCtx,
    layer: u32,
    tree: u64,
    first: u32,
    count: u32,
    s: &mut Scratch,
    mut capture: impl FnMut(usize, usize, u32, &Node),
) -> Vec<Node> {
    let adrs = leaf_chain_adrs(layer, tree, first, count);
    let n = adrs.len();
    let mut vals = vec![[0u32; 8]; n];
    sctx.wots_sk(ctx, &adrs, &mut vals, s);
    for (j, v) in vals.iter().enumerate() {
        capture(j / WOTS_LEN, j % WOTS_LEN, 0, v);
    }
    let start = vec![0u8; n];
    let steps = vec![(W - 1) as u8; n];
    ctx.chains(&adrs, &start, &steps, &mut vals, s, |j, pos, v| {
        capture(j / WOTS_LEN, j % WOTS_LEN, pos, v)
    });
    vals
}

/// WOTS+ signature of digest `m` with OTS key (layer, tree, leaf), computed
/// from the secret key.
pub fn sign(
    ctx: &HashCtx,
    sctx: &SecretCtx,
    layer: u32,
    tree: u64,
    leaf: u32,
    m: &Node,
    s: &mut Scratch,
) -> Vec<Node> {
    let adrs = leaf_chain_adrs(layer, tree, leaf, 1);
    let mut vals = vec![[0u32; 8]; WOTS_LEN];
    sctx.wots_sk(ctx, &adrs, &mut vals, s);
    let digits = wots_digits(m);
    ctx.chains(&adrs, &[0; WOTS_LEN], &digits, &mut vals, s, |_, _, _| {});
    vals
}

/// Finishes a WOTS+ signature from intermediate chain values: chain `i`
/// holds `vals[i]` at position `pos[i] <= digits[i]` and is advanced to
/// `digits[i]`.
pub fn advance_to(
    ctx: &HashCtx,
    layer: u32,
    tree: u64,
    leaf: u32,
    vals: &mut [Node],
    pos: &[u8; WOTS_LEN],
    digits: &[u8; WOTS_LEN],
    s: &mut Scratch,
) {
    if pos == digits {
        return;
    }
    let adrs = leaf_chain_adrs(layer, tree, leaf, 1);
    let mut steps = [0u8; WOTS_LEN];
    for i in 0..WOTS_LEN {
        debug_assert!(pos[i] <= digits[i]);
        steps[i] = digits[i] - pos[i];
    }
    ctx.chains(&adrs, pos, &steps, vals, s, |_, _, _| {});
}

/// WOTS+ public key recovered from a signature (RFC 8391 Algorithm 6).
pub fn pk_from_sig(
    ctx: &HashCtx,
    layer: u32,
    tree: u64,
    leaf: u32,
    sig: &[Node],
    m: &Node,
    s: &mut Scratch,
) -> Vec<Node> {
    debug_assert_eq!(sig.len(), WOTS_LEN);
    let adrs = leaf_chain_adrs(layer, tree, leaf, 1);
    let digits = wots_digits(m);
    let mut steps = [0u8; WOTS_LEN];
    for i in 0..WOTS_LEN {
        steps[i] = (W - 1) as u8 - digits[i];
    }
    let mut vals = sig.to_vec();
    ctx.chains(&adrs, &digits, &steps, &mut vals, s, |_, _, _| {});
    vals
}

/// Secret chain values of one OTS key at positions `0, stride, 2*stride, ...`
/// (chain-major: `chain * per_chain + pos / stride`). Wiped on drop.
///
/// The slot records which OTS key it belongs to, so a signer can check it
/// against the index it signs before releasing any of its values.
pub struct ChainSlot {
    layer: u32,
    tree: u64,
    leaf: u32,
    vals: Box<[Node]>,
}

impl ChainSlot {
    /// Chain values of OTS key (`layer`, `tree`, `leaf`).
    pub fn new(layer: u32, tree: u64, leaf: u32, vals: Box<[Node]>) -> Self {
        ChainSlot {
            layer,
            tree,
            leaf,
            vals,
        }
    }

    /// Whether these are the chain values of OTS key (`layer`, `tree`, `leaf`).
    #[inline]
    pub fn is_key(&self, layer: u32, tree: u64, leaf: u32) -> bool {
        (self.layer, self.tree, self.leaf) == (layer, tree, leaf)
    }

    #[inline]
    pub fn get(&self, chain: usize, slot: usize, per_chain: usize) -> &Node {
        &self.vals[chain * per_chain + slot]
    }

    pub fn len(&self) -> usize {
        self.vals.len()
    }

    pub fn is_empty(&self) -> bool {
        self.vals.is_empty()
    }
}

impl Drop for ChainSlot {
    fn drop(&mut self) {
        self.vals.zeroize();
    }
}

impl std::fmt::Debug for ChainSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ChainSlot(layer {}, tree {}, leaf {}: {} values)",
            self.layer,
            self.tree,
            self.leaf,
            self.vals.len()
        )
    }
}
