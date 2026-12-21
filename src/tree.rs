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

//! L-trees, leaves and subtrees (RFC 8391 §4.1.5–4.1.9), batched across
//! many leaves so the batch hash layer always sees wide inputs.

use crate::hash::{Adrs, HashCtx, Node, Scratch, SecretCtx, adrs_hashtree, adrs_ltree};
use crate::params::{W, WOTS_LEN};
use crate::wots::{self, ChainSlot};

/// Compresses `count` WOTS+ public keys (leaf-major in `pks`, which is
/// overwritten) with L-trees. Leaf `l` uses L-tree address `first + l`.
pub fn ltrees(
    ctx: &HashCtx,
    layer: u32,
    tree: u64,
    first: u32,
    count: u32,
    pks: &mut [Node],
    s: &mut Scratch,
) -> Vec<Node> {
    let count = count as usize;
    debug_assert_eq!(pks.len(), count * WOTS_LEN);
    let mut len = WOTS_LEN;
    let mut height = 0u32;
    let mut adrs: Vec<Adrs> = Vec::new();
    let mut left: Vec<Node> = Vec::new();
    let mut right: Vec<Node> = Vec::new();
    let mut out: Vec<Node> = Vec::new();
    while len > 1 {
        let pairs = len / 2;
        adrs.clear();
        left.clear();
        right.clear();
        for l in 0..count {
            let row = &pks[l * WOTS_LEN..];
            for i in 0..pairs {
                adrs.push(adrs_ltree(layer, tree, first + l as u32, height, i as u32));
                left.push(row[2 * i]);
                right.push(row[2 * i + 1]);
            }
        }
        out.resize(adrs.len(), [0; 8]);
        ctx.rand_hash(&adrs, &left, &right, &mut out, s);
        for l in 0..count {
            let row = &mut pks[l * WOTS_LEN..(l + 1) * WOTS_LEN];
            row[..pairs].copy_from_slice(&out[l * pairs..(l + 1) * pairs]);
            if len % 2 == 1 {
                row[pairs] = row[len - 1];
            }
        }
        len = len.div_ceil(2);
        height += 1;
    }
    (0..count).map(|l| pks[l * WOTS_LEN]).collect()
}

/// Chain capture request for [`leaves`]: keep chain values at positions
/// that are multiples of `stride` for leaves `>= from_leaf`.
#[derive(Clone, Copy, Debug)]
pub struct Capture {
    pub stride: u8,
    pub from_leaf: u32,
}

impl Capture {
    /// Values kept per chain.
    #[inline]
    pub fn per_chain(stride: u8) -> usize {
        (W as usize).div_ceil(stride as usize)
    }
}

/// Leaves `first .. first + count` of subtree (layer, tree), plus the chain
/// capture for the leaves selected by `capture`.
pub fn leaves(
    ctx: &HashCtx,
    sctx: &SecretCtx,
    layer: u32,
    tree: u64,
    first: u32,
    count: u32,
    capture: Option<Capture>,
    s: &mut Scratch,
) -> (Vec<Node>, Vec<(u32, ChainSlot)>) {
    let mut slots: Vec<(u32, Vec<Node>)> = Vec::new();
    let mut pks = match capture {
        None => wots::public_keys(ctx, sctx, layer, tree, first, count, s, |_, _, _, _| {}),
        Some(c) => {
            let per = Capture::per_chain(c.stride);
            let lo = c.from_leaf.saturating_sub(first).min(count);
            for l in lo..count {
                slots.push((first + l, vec![[0; 8]; per * WOTS_LEN]));
            }
            let stride = c.stride as u32;
            wots::public_keys(
                ctx,
                sctx,
                layer,
                tree,
                first,
                count,
                s,
                |l, chain, pos, v| {
                    let l = l as u32;
                    if l >= lo && pos % stride == 0 {
                        slots[(l - lo) as usize].1[chain * per + (pos / stride) as usize] = *v;
                    }
                },
            )
        }
    };
    let lv = ltrees(ctx, layer, tree, first, count, &mut pks, s);
    let slots = slots
        .into_iter()
        .map(|(l, v)| (l, ChainSlot::new(layer, tree, l, v.into_boxed_slice())))
        .collect();
    (lv, slots)
}

/// Hashes a row of nodes at `height` (first node index `first`) up
/// `levels` levels. Returns the rows for heights `height ..= height + levels`
/// (the input row first). `row.len()` must be a multiple of `2^levels` and
/// `first` aligned to it.
pub fn hash_up(
    ctx: &HashCtx,
    layer: u32,
    tree: u64,
    height: u32,
    first: u32,
    row: Vec<Node>,
    levels: u32,
    s: &mut Scratch,
) -> Vec<Vec<Node>> {
    let mut rows = vec![row];
    let mut adrs = Vec::new();
    let mut left = Vec::new();
    let mut right = Vec::new();
    for k in 0..levels {
        let prev = rows.last().unwrap();
        let n = prev.len() / 2;
        let base = first >> (k + 1);
        adrs.clear();
        left.clear();
        right.clear();
        for i in 0..n {
            adrs.push(adrs_hashtree(layer, tree, height + k, base + i as u32));
            left.push(prev[2 * i]);
            right.push(prev[2 * i + 1]);
        }
        let mut out = vec![[0; 8]; n];
        ctx.rand_hash(&adrs, &left, &right, &mut out, s);
        rows.push(out);
    }
    rows
}

/// `RAND_HASH` of two siblings into their parent at `height + 1`, index
/// `parent_index`.
pub fn parent(
    ctx: &HashCtx,
    layer: u32,
    tree: u64,
    height: u32,
    parent_index: u32,
    l: &Node,
    r: &Node,
    s: &mut Scratch,
) -> Node {
    let mut out = [[0; 8]];
    ctx.rand_hash(
        &[adrs_hashtree(layer, tree, height, parent_index)],
        &[*l],
        &[*r],
        &mut out,
        s,
    );
    out[0]
}

/// Root from a leaf and its authentication path (RFC 8391 Algorithm 13,
/// last loop).
pub fn root_from_auth(
    ctx: &HashCtx,
    layer: u32,
    tree: u64,
    leaf: u32,
    leaf_node: &Node,
    auth: &[Node],
    s: &mut Scratch,
) -> Node {
    let mut node = *leaf_node;
    for (k, a) in auth.iter().enumerate() {
        let i = leaf >> k;
        node = if i & 1 == 0 {
            parent(ctx, layer, tree, k as u32, i >> 1, &node, a, s)
        } else {
            parent(ctx, layer, tree, k as u32, i >> 1, a, &node, s)
        };
    }
    node
}

/// Every node of one subtree, level by level (level 0 = leaves).
#[derive(Clone, Debug)]
pub struct TreeNodes {
    pub height: u32,
    pub nodes: Vec<Node>,
}

impl TreeNodes {
    pub fn new(height: u32) -> Self {
        TreeNodes {
            height,
            nodes: vec![[0; 8]; (2usize << height) - 1],
        }
    }

    #[inline]
    pub fn offset(&self, level: u32) -> usize {
        (2usize << self.height) - (2usize << (self.height - level))
    }

    #[inline]
    pub fn get(&self, level: u32, i: u32) -> &Node {
        &self.nodes[self.offset(level) + i as usize]
    }

    #[inline]
    pub fn set(&mut self, level: u32, i: u32, v: Node) {
        let o = self.offset(level);
        self.nodes[o + i as usize] = v;
    }

    pub fn root(&self) -> &Node {
        self.nodes.last().unwrap()
    }

    /// Authentication path of `leaf`: the sibling at each level.
    pub fn auth_path(&self, leaf: u32) -> impl Iterator<Item = &Node> + '_ {
        (0..self.height).map(move |k| self.get(k, (leaf >> k) ^ 1))
    }
}

/// Leaves per work unit when computing subtrees: 16 leaves = 1072 chains,
/// exactly 67 full 16-lane batches.
pub const CHUNK_LEAVES: u32 = 16;

/// A computed aligned block of leaves and the internal nodes above them.
pub struct Chunk {
    pub first: u32,
    /// Rows from leaves (level 0) up to the chunk root.
    pub rows: Vec<Vec<Node>>,
    pub slots: Vec<(u32, ChainSlot)>,
}

/// Computes leaves `first .. first + count` (count a power of two, `first`
/// aligned to it) and their internal nodes.
pub fn chunk(
    ctx: &HashCtx,
    sctx: &SecretCtx,
    layer: u32,
    tree: u64,
    first: u32,
    count: u32,
    capture: Option<Capture>,
    s: &mut Scratch,
) -> Chunk {
    debug_assert!(count.is_power_of_two() && first.is_multiple_of(count));
    let (lv, slots) = leaves(ctx, sctx, layer, tree, first, count, capture, s);
    let rows = hash_up(ctx, layer, tree, 0, first, lv, count.trailing_zeros(), s);
    Chunk { first, rows, slots }
}

impl TreeNodes {
    /// Stores a chunk's nodes.
    pub fn store_chunk(&mut self, c: &Chunk) {
        for (k, row) in c.rows.iter().enumerate() {
            let base = c.first >> k;
            for (i, v) in row.iter().enumerate() {
                self.set(k as u32, base + i as u32, *v);
            }
        }
    }
}

/// Computes a complete subtree, in parallel over chunks when the `rayon`
/// feature is enabled. Returns the nodes and the chain capture.
pub fn full_tree(
    ctx: &HashCtx,
    sctx: &SecretCtx,
    height: u32,
    layer: u32,
    tree: u64,
    capture: Option<Capture>,
) -> (TreeNodes, Vec<(u32, ChainSlot)>) {
    let mut t = TreeNodes::new(height);
    let mut slots = Vec::new();
    for c in full_tree_chunks(ctx, sctx, height, layer, tree, capture) {
        t.store_chunk(&c);
        slots.extend(c.slots);
    }
    finish_tree(ctx, &mut t, layer, tree, &mut Scratch::default());
    (t, slots)
}

/// The chunks of a complete subtree (computed in parallel with `rayon`).
pub fn full_tree_chunks(
    ctx: &HashCtx,
    sctx: &SecretCtx,
    height: u32,
    layer: u32,
    tree: u64,
    capture: Option<Capture>,
) -> Vec<Chunk> {
    let total = 1u32 << height;
    let per = CHUNK_LEAVES.min(total);
    let firsts: Vec<u32> = (0..total).step_by(per as usize).collect();
    let work = |&first: &u32| {
        let mut s = Scratch::default();
        chunk(ctx, sctx, layer, tree, first, per, capture, &mut s)
    };
    #[cfg(feature = "rayon")]
    {
        use rayon::prelude::*;
        firsts.par_iter().map(work).collect()
    }
    #[cfg(not(feature = "rayon"))]
    {
        firsts.iter().map(work).collect()
    }
}

/// Fills every level above the chunk roots (requires all chunks stored).
pub fn finish_tree(ctx: &HashCtx, t: &mut TreeNodes, layer: u32, tree: u64, s: &mut Scratch) {
    let start = CHUNK_LEAVES.trailing_zeros().min(t.height);
    let o = t.offset(start);
    let row: Vec<Node> = t.nodes[o..o + (1usize << (t.height - start))].to_vec();
    let rows = hash_up(ctx, layer, tree, start, 0, row, t.height - start, s);
    for (k, row) in rows.iter().enumerate().skip(1) {
        for (i, v) in row.iter().enumerate() {
            t.set(start + k as u32, i as u32, *v);
        }
    }
}
