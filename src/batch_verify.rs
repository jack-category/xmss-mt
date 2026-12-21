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

//! Batch verification across signatures and keys.
//!
//! Verifying one signature leaves SHA-256 lanes idle: WOTS+ chains have
//! ragged lengths and the L-tree and auth-path levels shrink to a few hashes.
//! [`verify_batch`] runs the same level of many signatures (possibly from
//! different signers) in one batch, so the batch hash layer always has wide
//! inputs. Results are identical to verifying each item on its own with
//! [`Verifier::verify`], including the Verifier's upper-layer cache.

use std::collections::HashMap;

use crate::Error;
use crate::hash::{
    Adrs, Node, Scratch, adrs_hashtree, adrs_ltree, adrs_ots, hash_message, multi, node_from_bytes,
    wots_digits,
};
use crate::keys::{Verifier, signature_index, upper_layers};
use crate::params::{N, W, WOTS_LEN};
use crate::sha256::{BlockSchedule, Cv};

/// One layer of one signature.
struct Job<'a> {
    key: u32,
    layer: u32,
    tree: u64,
    leaf: u32,
    height: u32,
    msg: Node,
    /// The layer's bytes: WOTS+ signature, then auth path.
    bytes: &'a [u8],
}

/// Roots of the subtrees for every job, computed level by level across jobs.
fn layer_roots(mids: &[Cv], pad: &BlockSchedule, jobs: &[Job<'_>], s: &mut Scratch) -> Vec<Node> {
    let n = jobs.len();
    // WOTS+ public keys from the signatures.
    let mut key = Vec::with_capacity(n * WOTS_LEN);
    let mut adrs: Vec<Adrs> = Vec::with_capacity(n * WOTS_LEN);
    let mut start = Vec::with_capacity(n * WOTS_LEN);
    let mut steps = Vec::with_capacity(n * WOTS_LEN);
    let mut vals: Vec<Node> = Vec::with_capacity(n * WOTS_LEN);
    for j in jobs {
        let digits = wots_digits(&j.msg);
        for (i, &d) in digits.iter().enumerate() {
            key.push(j.key);
            adrs.push(adrs_ots(j.layer, j.tree, j.leaf, i as u32));
            start.push(d);
            steps.push((W - 1) as u8 - d);
            vals.push(node_from_bytes(&j.bytes[i * N..]));
        }
    }
    multi::chains(mids, &key, &adrs, &start, &steps, &mut vals, s);

    // L-trees, one level of every job at a time.
    let mut len = WOTS_LEN;
    let mut height = 0u32;
    let (mut kk, mut l, mut r) = (Vec::new(), Vec::new(), Vec::new());
    let mut out = Vec::new();
    while len > 1 {
        let pairs = len / 2;
        kk.clear();
        adrs.clear();
        l.clear();
        r.clear();
        for (jn, j) in jobs.iter().enumerate() {
            let row = &vals[jn * WOTS_LEN..];
            for i in 0..pairs {
                kk.push(j.key);
                adrs.push(adrs_ltree(j.layer, j.tree, j.leaf, height, i as u32));
                l.push(row[2 * i]);
                r.push(row[2 * i + 1]);
            }
        }
        out.resize(kk.len(), [0; 8]);
        multi::rand_hash(mids, pad, &kk, &adrs, &l, &r, &mut out, s);
        for jn in 0..n {
            let row = &mut vals[jn * WOTS_LEN..(jn + 1) * WOTS_LEN];
            row[..pairs].copy_from_slice(&out[jn * pairs..(jn + 1) * pairs]);
            if len % 2 == 1 {
                row[pairs] = row[len - 1];
            }
        }
        len = len.div_ceil(2);
        height += 1;
    }
    let mut nodes: Vec<Node> = (0..n).map(|jn| vals[jn * WOTS_LEN]).collect();

    // Auth paths, one level of every job at a time.
    let max_h = jobs.iter().map(|j| j.height).max().unwrap_or(0);
    let mut who = Vec::new();
    for k in 0..max_h {
        who.clear();
        kk.clear();
        adrs.clear();
        l.clear();
        r.clear();
        for (jn, j) in jobs.iter().enumerate().filter(|(_, j)| k < j.height) {
            let i = j.leaf >> k;
            let auth = node_from_bytes(&j.bytes[(WOTS_LEN + k as usize) * N..]);
            who.push(jn);
            kk.push(j.key);
            adrs.push(adrs_hashtree(j.layer, j.tree, k, i >> 1));
            let (a, b) = if i & 1 == 0 {
                (nodes[jn], auth)
            } else {
                (auth, nodes[jn])
            };
            l.push(a);
            r.push(b);
        }
        out.resize(kk.len(), [0; 8]);
        multi::rand_hash(mids, pad, &kk, &adrs, &l, &r, &mut out, s);
        for (o, &jn) in out.iter().zip(&who) {
            nodes[jn] = *o;
        }
    }
    nodes
}

/// Verifies many `(verifier, message, signature)` items together. Returns
/// one result per item, identical to `verifier.verify(message, signature)`;
/// fully verified upper layers are recorded in each Verifier's cache.
pub fn verify_batch(items: &[(&Verifier, &[u8], &[u8])]) -> Vec<Result<(), Error>> {
    let mut res: Vec<Result<(), Error>> = Vec::with_capacity(items.len());
    if items.is_empty() {
        return res;
    }
    let mids: Vec<Cv> = items
        .iter()
        .map(|(v, _, _)| *v.ctx().prf_midstate())
        .collect();
    let pad = items[0].0.ctx().pad128().clone();
    let mut s = Scratch::default();

    // Parse and hash the messages.
    let mut jobs = Vec::new();
    let mut idxs = vec![0u64; items.len()];
    for (i, &(v, msg, sig)) in items.iter().enumerate() {
        let pk = v.public_key();
        let p = &pk.params;
        match signature_index(p, sig) {
            Err(e) => res.push(Err(e)),
            Ok(idx) if p.h < 64 && idx >= p.max_signatures() => {
                res.push(Err(Error::InvalidSignature))
            }
            Ok(idx) => {
                let ib = p.index_bytes();
                let r = node_from_bytes(&sig[ib..]);
                idxs[i] = idx;
                jobs.push(Job {
                    key: i as u32,
                    layer: 0,
                    tree: p.tree_index(idx, 0),
                    leaf: p.leaf_index(idx, 0),
                    height: p.tree_height(),
                    msg: hash_message(&r, &pk.root, idx, msg),
                    bytes: &sig[ib + N..],
                });
                res.push(Ok(()));
            }
        }
    }

    // Bottom layer for everyone, then the cache decides who needs layers 1..d.
    let roots0 = layer_roots(&mids, &pad, &jobs, &mut s);
    let upper_of = |i: usize| {
        let (v, _, sig) = items[i];
        upper_layers(&v.public_key().params, sig)
    };
    let mut pending: Vec<(usize, Node, Node)> = Vec::new(); // (item, root0, current node)
    // Items whose upper layers would repeat a pending item's computation
    // exactly (same key, bottom subtree, bottom root and upper bytes, as
    // for all signatures of one subtree): (item, pending index). They take
    // that item's result, as a Verifier loop would after caching it.
    let mut same_as: Vec<(usize, usize)> = Vec::new();
    let mut groups: HashMap<(u64, Node), Vec<usize>> = HashMap::new();
    for (j, root0) in jobs.iter().zip(roots0) {
        let i = j.key as usize;
        let v = items[i].0;
        let pk = v.public_key();
        let p = &pk.params;
        let upper = upper_of(i);
        if p.d == 1 {
            if root0 != pk.root {
                res[i] = Err(Error::InvalidSignature);
            }
        } else if !v.is_cached(j.tree, &root0, upper) {
            let reps = groups.entry((j.tree, root0)).or_default();
            let found = reps.iter().copied().find(|&pn| {
                let r = pending[pn].0;
                items[r].0.public_key() == pk && upper_of(r) == upper
            });
            match found {
                Some(pn) => same_as.push((i, pn)),
                None => {
                    reps.push(pending.len());
                    pending.push((i, root0, root0));
                }
            }
        }
    }
    let max_d = pending
        .iter()
        .map(|&(i, ..)| items[i].0.public_key().params.d)
        .max()
        .unwrap_or(1);
    for layer in 1..max_d {
        let mut jobs = Vec::new();
        let mut who = Vec::new();
        for (pn, &(i, _, node)) in pending.iter().enumerate() {
            let p = &items[i].0.public_key().params;
            if layer >= p.d {
                continue;
            }
            let off = (layer as usize - 1) * p.layer_bytes();
            jobs.push(Job {
                key: i as u32,
                layer,
                tree: p.tree_index(idxs[i], layer),
                leaf: p.leaf_index(idxs[i], layer),
                height: p.tree_height(),
                msg: node,
                bytes: &upper_of(i)[off..],
            });
            who.push(pn);
        }
        for (root, pn) in layer_roots(&mids, &pad, &jobs, &mut s).into_iter().zip(who) {
            pending[pn].2 = root;
        }
    }
    let remember = |i: usize, root0: Node| {
        let v = items[i].0;
        let tree0 = v.public_key().params.tree_index(idxs[i], 0);
        if !v.is_cached(tree0, &root0, upper_of(i)) {
            v.remember(tree0, root0, upper_of(i));
        }
    };
    for &(i, root0, top) in &pending {
        if top == items[i].0.public_key().root {
            remember(i, root0);
        } else {
            res[i] = Err(Error::InvalidSignature);
        }
    }
    for (i, pn) in same_as {
        let (r, root0, _) = pending[pn];
        if res[r].is_ok() {
            remember(i, root0);
        } else {
            res[i] = Err(Error::InvalidSignature);
        }
    }
    res
}
