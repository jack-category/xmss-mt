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

//! Stateful XMSS^MT signing.
//!
//! # Caches
//!
//! For every layer the signer keeps all nodes of the *current* subtree
//! (auth paths are lookups) and builds the *next* subtree incrementally in
//! the background, in chunks of 16 leaves. For layers above the bottom it
//! keeps the WOTS+ signature of the root below (computed once, when the
//! lower next tree completes) and the serialized signature bytes of layers
//! `1..d`, which only change when the bottom tree rolls over.
//!
//! For the bottom layer it optionally keeps a *chain cache*: while a
//! bottom-layer leaf is computed (as part of building the next tree), the
//! WOTS+ chain values at positions `0, s, 2s, …` are kept. Signing then
//! only advances each chain by at most `s - 1` steps. With `s = 1` signing
//! does no WOTS+ hashing at all; with no cache it recomputes the WOTS+
//! signature from the secret key (~2.1 K compressions). The cache entry of a
//! leaf is wiped when its index is signed.
//!
//! # Work split
//!
//! [`Signer::sign`] takes a short lock to pick up its index and cached
//! pieces, then hashes the message and assembles the signature without the
//! lock. Background work ([`Signer::maintain`], or a thread started with
//! [`Signer::spawn_maintenance`]) computes next-tree chunks and root
//! signatures outside the lock and commits them with a short lock. If a
//! signature needs a tree that is not finished (maintenance fell behind),
//! `sign` completes it synchronously.
//!
//! # Index safety
//!
//! Indices are handed out in order and only below the durable high-water
//! mark of the [`IndexLog`]; see [`crate::index_log`].

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::Error;
use crate::hash::{HashCtx, Node, Scratch, SecretCtx, hash_message, wots_digits, write_node};
use crate::index_log::{IndexLog, LogError};
use crate::keys::{KeyId, PublicKey, SecretKey};
use crate::params::{N, Params, WOTS_LEN};
use crate::tree::{self, CHUNK_LEAVES, Capture, Chunk, TreeNodes};
use crate::wots::{self, ChainSlot};

/// Signer tuning.
#[derive(Clone, Debug)]
pub struct SignerConfig {
    /// Stride of the bottom-layer chain cache: 1, 2, 4, 8 or 16, or `None`
    /// to disable it. Memory is about `(2^h' + lookahead) * 67 * (16 / s) * 32`
    /// bytes (h' = 10, default lookahead: 35.6 MiB at s = 1, 8.9 MiB at
    /// s = 4, 2.2 MiB at s = 16);
    /// signing advances each chain by up to `s - 1` steps.
    pub chain_stride: Option<u8>,
    /// How many bottom-layer leaves of the next tree may be computed ahead
    /// of the current tree's consumption (bounds chain-cache memory to
    /// `2^h' + lookahead` leaves). Clamped to at least two chunks.
    pub lookahead: u32,
    /// Indices reserved per durable log write. A crash loses up to
    /// `reserve_chunk + reserve_low_water` indices. Clamped to
    /// `max(1, 2^h / 256)` so that small keys survive many restarts.
    pub reserve_chunk: u64,
    /// Background maintenance extends the reservation when fewer than this
    /// many reserved indices remain. Clamped to the effective
    /// `reserve_chunk`. Zero disables prefetching. In nonblocking mode,
    /// maintenance still refills an empty reservation.
    pub reserve_low_water: u64,
    /// When the reservation is used up: block on the log (`true`) or fail
    /// with [`Error::ReservationUnavailable`] (`false`).
    pub block_on_reservation: bool,
}

impl Default for SignerConfig {
    fn default() -> Self {
        SignerConfig {
            chain_stride: Some(4),
            lookahead: 64,
            reserve_chunk: 4096,
            reserve_low_water: 2048,
            block_on_reservation: true,
        }
    }
}

impl SignerConfig {
    /// Chain caches for h' > 12 would need gigabytes; they are disabled.
    fn effective_stride(&self, params: &Params) -> Option<u8> {
        match self.chain_stride {
            Some(s) if params.tree_height() <= 12 => Some(s),
            _ => None,
        }
    }
}

/// Immutable per-key context.
struct KeyCtx {
    params: Params,
    pk: PublicKey,
    key_id: KeyId,
    ctx: HashCtx,
    sctx: SecretCtx,
    stride: Option<u8>,
    lookahead: u32,
    chunk: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ChunkState {
    Todo,
    InFlight,
    Done,
}

/// A subtree under construction.
struct Builder {
    tree: u64,
    nodes: TreeNodes,
    present: Vec<bool>,
    chunks: Vec<ChunkState>,
    complete: bool,
}

impl Builder {
    fn new(k: &KeyCtx, tree: u64) -> Self {
        let h = k.params.tree_height();
        let nodes = TreeNodes::new(h);
        let n = nodes.nodes.len();
        Builder {
            tree,
            nodes,
            present: vec![false; n],
            chunks: vec![ChunkState::Todo; (k.params.leaves_per_tree() / k.chunk) as usize],
            complete: false,
        }
    }

    #[inline]
    fn has(&self, level: u32, i: u32) -> bool {
        self.present[self.nodes.offset(level) + i as usize]
    }

    fn put(&mut self, level: u32, i: u32, v: Node) {
        self.nodes.set(level, i, v);
        let o = self.nodes.offset(level) + i as usize;
        self.present[o] = true;
    }

    /// Computes every missing parent whose children are both present
    /// (only needed when chunks complete out of order).
    fn fill_parents(&mut self, k: &KeyCtx, layer: u32, from_level: u32, s: &mut Scratch) {
        let h = self.nodes.height;
        for level in from_level..h {
            for i in 0..(1u32 << (h - level - 1)) {
                if !self.has(level + 1, i) && self.has(level, 2 * i) && self.has(level, 2 * i + 1) {
                    let p = tree::parent(
                        &k.ctx,
                        layer,
                        self.tree,
                        level,
                        i,
                        self.nodes.get(level, 2 * i),
                        self.nodes.get(level, 2 * i + 1),
                        s,
                    );
                    self.put(level + 1, i, p);
                }
            }
        }
        self.complete = self.has(h, 0);
    }
}

struct Layer {
    cur: Arc<TreeNodes>,
    cur_tree: u64,
    next: Option<Builder>,
    /// (layers >= 1) WOTS+ signature, by this layer's current leaf, of the
    /// current root of the layer below.
    root_sig: Vec<Node>,
    /// (layers >= 1) WOTS+ signature of the *next* root of the layer below:
    /// (that tree's index, signature).
    next_root_sig: Option<(u64, Vec<Node>)>,
    /// Lower-layer tree whose root a background job is signing.
    root_sig_in_flight: Option<u64>,
}

struct State {
    layers: Vec<Layer>,
    /// Chain cache of the current bottom tree, per leaf.
    cur_chains: Vec<Option<ChainSlot>>,
    /// Chain cache of the next bottom tree, per leaf.
    next_chains: Vec<Option<ChainSlot>>,
    /// Leaves `< consumed` of the current bottom tree are used.
    consumed: u32,
    /// Serialized signature layers `1..d` for the current bottom tree.
    upper: Arc<Vec<u8>>,
}

enum Job {
    Chunk {
        layer: u32,
        tree: u64,
        first: u32,
        capture: Option<Capture>,
        siblings: Vec<Node>,
    },
    RootSig {
        layer: u32,
        below_tree: u64,
        msg: Node,
    },
}

enum JobResult {
    Chunk {
        layer: u32,
        tree: u64,
        chunk: Chunk,
        ancestors: Vec<Node>,
    },
    RootSig {
        layer: u32,
        below_tree: u64,
        sig: Vec<Node>,
    },
}

impl KeyCtx {
    fn run(&self, job: Job, s: &mut Scratch) -> JobResult {
        match job {
            Job::Chunk {
                layer,
                tree,
                first,
                capture,
                siblings,
            } => {
                let chunk = tree::chunk(
                    &self.ctx, &self.sctx, layer, tree, first, self.chunk, capture, s,
                );
                let base = self.chunk.trailing_zeros();
                let mut i = first >> base;
                let mut node = chunk.rows.last().unwrap()[0];
                let mut ancestors = Vec::with_capacity(siblings.len());
                for (level, sib) in (base..).zip(&siblings) {
                    node = tree::parent(&self.ctx, layer, tree, level, i >> 1, sib, &node, s);
                    ancestors.push(node);
                    i >>= 1;
                }
                JobResult::Chunk {
                    layer,
                    tree,
                    chunk,
                    ancestors,
                }
            }
            Job::RootSig {
                layer,
                below_tree,
                msg,
            } => {
                let th = self.params.tree_height();
                let tree = below_tree >> th;
                let leaf = (below_tree & (self.params.leaves_per_tree() as u64 - 1)) as u32;
                let sig = wots::sign(&self.ctx, &self.sctx, layer, tree, leaf, &msg, s);
                JobResult::RootSig {
                    layer,
                    below_tree,
                    sig,
                }
            }
        }
    }

    fn capture_for(&self, layer: u32) -> Option<Capture> {
        if layer == 0 {
            self.stride.map(|stride| Capture {
                stride,
                from_leaf: 0,
            })
        } else {
            None
        }
    }

    fn per_chain(&self) -> usize {
        self.stride.map_or(0, Capture::per_chain)
    }
}

impl State {
    /// Picks the next background job and marks it in flight.
    fn next_job(&mut self, k: &KeyCtx) -> Option<Job> {
        let d = k.params.d as usize;
        // Root signatures of finished next trees.
        for j in 1..d {
            let (lo, hi) = self.layers.split_at_mut(j);
            if let Some(b) = &lo[j - 1].next
                && b.complete
                && hi[0].next_root_sig.is_none()
                && hi[0].root_sig_in_flight != Some(b.tree)
            {
                hi[0].root_sig_in_flight = Some(b.tree);
                return Some(Job::RootSig {
                    layer: j as u32,
                    below_tree: b.tree,
                    msg: *b.nodes.root(),
                });
            }
        }
        // Next-tree chunks, bottom layer first. The bottom layer may run at
        // most `lookahead` leaves ahead of consumption (chain-cache memory).
        for j in 0..d {
            let consumed = self.consumed;
            let Some(b) = self.layers[j].next.as_mut() else {
                continue;
            };
            let Some(c) = b.chunks.iter().position(|&c| c == ChunkState::Todo) else {
                continue;
            };
            let end = (c as u32 + 1) * k.chunk;
            if j == 0 && k.stride.is_some() && end > consumed.saturating_add(k.lookahead) {
                continue;
            }
            b.chunks[c] = ChunkState::InFlight;
            let first = c as u32 * k.chunk;
            // Left siblings on the path above the chunk root, so the job can
            // compute those ancestors outside the lock.
            let mut siblings = Vec::new();
            let mut level = k.chunk.trailing_zeros();
            let mut i = first >> level;
            while level < b.nodes.height && i & 1 == 1 && b.has(level, i - 1) {
                siblings.push(*b.nodes.get(level, i - 1));
                level += 1;
                i >>= 1;
            }
            return Some(Job::Chunk {
                layer: j as u32,
                tree: b.tree,
                first,
                capture: k.capture_for(j as u32),
                siblings,
            });
        }
        None
    }

    fn commit(&mut self, k: &KeyCtx, r: JobResult, s: &mut Scratch) {
        match r {
            JobResult::Chunk {
                layer,
                tree,
                chunk,
                ancestors,
            } => {
                let l = &mut self.layers[layer as usize];
                let Some(b) = l.next.as_mut().filter(|b| b.tree == tree) else {
                    return;
                };
                let c = (chunk.first / k.chunk) as usize;
                if b.chunks[c] == ChunkState::Done {
                    return;
                }
                for (lv, row) in chunk.rows.iter().enumerate() {
                    let base = chunk.first >> lv;
                    for (i, v) in row.iter().enumerate() {
                        b.put(lv as u32, base + i as u32, *v);
                    }
                }
                let mut level = k.chunk.trailing_zeros();
                for a in &ancestors {
                    level += 1;
                    b.put(level, chunk.first >> level, *a);
                }
                b.chunks[c] = ChunkState::Done;
                b.fill_parents(k, layer, k.chunk.trailing_zeros(), s);
                if layer == 0 {
                    for (leaf, slot) in chunk.slots {
                        self.next_chains[leaf as usize] = Some(slot);
                    }
                }
            }
            JobResult::RootSig {
                layer,
                below_tree,
                sig,
            } => {
                let j = layer as usize;
                // A stale job (its tree rolled over meanwhile) must not clear
                // the flag of a newer one.
                if self.layers[j].root_sig_in_flight == Some(below_tree) {
                    self.layers[j].root_sig_in_flight = None;
                }
                if self.layers[j - 1]
                    .next
                    .as_ref()
                    .is_some_and(|b| b.tree == below_tree)
                {
                    self.layers[j].next_root_sig = Some((below_tree, sig));
                }
            }
        }
    }

    /// Makes the caches serve index `idx` and picks up the pieces for
    /// signing it. Fails, before any secret is used, if a cache does not
    /// belong to `idx`'s subtree or OTS key (a bug: the caller poisons).
    fn pick_up(&mut self, k: &KeyCtx, idx: u64) -> Result<Parts, &'static str> {
        let mut s = Scratch::default();
        self.ensure_ready(k, idx, &mut s)?;
        let tree = k.params.tree_index(idx, 0);
        let leaf = k.params.leaf_index(idx, 0);
        let chains = self
            .cur_chains
            .get_mut(leaf as usize)
            .and_then(Option::take);
        // The chain values of another OTS key would be released as they
        // are wherever the digit is a multiple of the stride.
        if chains.as_ref().is_some_and(|c| !c.is_key(0, tree, leaf)) {
            return Err("chain cache entry belongs to another OTS key");
        }
        self.consumed = self.consumed.max(leaf + 1);
        Ok(Parts {
            idx,
            bottom: self.layers[0].cur.clone(),
            chains,
            upper: self.upper.clone(),
        })
    }

    /// Makes the caches serve index `idx` (rolling trees over, finishing
    /// them synchronously if maintenance fell behind).
    fn ensure_ready(&mut self, k: &KeyCtx, idx: u64, s: &mut Scratch) -> Result<(), &'static str> {
        let p = &k.params;
        let mut rolled = false;
        for j in 0..p.d as usize {
            let t = p.tree_index(idx, j as u32);
            if self.layers[j].cur_tree == t {
                continue;
            }
            // Indices are handed out one at a time under the state lock, so
            // a layer only ever moves on to the tree after its current one,
            // which is the one being built. Anything else would sign with
            // nodes, chain values or root signatures made for another tree.
            if self.layers[j].cur_tree.checked_add(1) != Some(t) {
                return Err("rollover does not move to the next subtree");
            }
            let Some(mut b) = self.layers[j].next.take_if(|b| b.tree == t) else {
                return Err("next subtree does not match the index");
            };
            rolled = true;
            if !b.complete {
                // Maintenance fell behind: finish the tree here. Chunks in
                // flight are recomputed; their late results are discarded.
                let firsts: Vec<u32> = (0..b.chunks.len())
                    .filter(|&c| b.chunks[c] != ChunkState::Done)
                    .map(|c| c as u32 * k.chunk)
                    .collect();
                for ch in chunks_parallel(k, j as u32, t, &firsts) {
                    for (lv, row) in ch.rows.iter().enumerate() {
                        for (i, v) in row.iter().enumerate() {
                            b.put(lv as u32, (ch.first >> lv) + i as u32, *v);
                        }
                    }
                    b.chunks[(ch.first / k.chunk) as usize] = ChunkState::Done;
                    if j == 0 {
                        for (leaf, slot) in ch.slots {
                            self.next_chains[leaf as usize] = Some(slot);
                        }
                    }
                }
                b.fill_parents(k, j as u32, k.chunk.trailing_zeros(), s);
            }
            let l = &mut self.layers[j];
            l.cur = Arc::new(b.nodes);
            l.cur_tree = t;
            l.next = (t + 1 < p.trees_at_layer(j as u32)).then(|| Builder::new(k, t + 1));
            if j == 0 {
                self.cur_chains = std::mem::take(&mut self.next_chains);
                self.next_chains = (0..p.leaves_per_tree()).map(|_| None).collect();
                self.consumed = 0;
            }
            if j + 1 < p.d as usize {
                let root = *self.layers[j].cur.root();
                let up = &mut self.layers[j + 1];
                up.root_sig = match up.next_root_sig.take() {
                    Some((bt, sig)) if bt == t => sig,
                    _ => match k.run(
                        Job::RootSig {
                            layer: j as u32 + 1,
                            below_tree: t,
                            msg: root,
                        },
                        s,
                    ) {
                        JobResult::RootSig { sig, .. } => sig,
                        _ => unreachable!(),
                    },
                };
                if up.root_sig_in_flight == Some(t) {
                    up.root_sig_in_flight = None;
                }
            }
        }
        if rolled {
            self.upper = Arc::new(upper_bytes(k, &self.layers, idx));
        }
        Ok(())
    }
}

/// Computes chunks `firsts` of `tree` at `layer`, on scoped threads when
/// there are several. Not rayon: this runs under the state lock, and a rayon
/// worker waiting in a join may steal a task (e.g. another `sign`) that
/// blocks on that same lock.
fn chunks_parallel(k: &KeyCtx, layer: u32, tree: u64, firsts: &[u32]) -> Vec<Chunk> {
    let run = |first: u32, s: &mut Scratch| {
        tree::chunk(
            &k.ctx,
            &k.sctx,
            layer,
            tree,
            first,
            k.chunk,
            k.capture_for(layer),
            s,
        )
    };
    let threads = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(CATCHUP_THREADS)
        .min(firsts.len());
    if threads <= 1 {
        let mut s = Scratch::default();
        return firsts.iter().map(|&f| run(f, &mut s)).collect();
    }
    let next = AtomicUsize::new(0);
    let work = || {
        let mut s = Scratch::default();
        let mut out = Vec::new();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(&first) = firsts.get(i) else {
                return out;
            };
            out.push(run(first, &mut s));
        }
    };
    std::thread::scope(|sc| {
        let hs: Vec<_> = (1..threads).map(|_| sc.spawn(work)).collect();
        let mut out = work();
        for h in hs {
            out.extend(h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)));
        }
        out
    })
}

/// Upper bound on threads for a synchronous catch-up.
const CATCHUP_THREADS: usize = 8;

/// Consumed chain-cache entries queued for maintenance to wipe; beyond this
/// `sign` wipes inline (bounds how many used leaves' secrets linger).
const WIPE_QUEUE: usize = 32;

/// Background log extension backoff after a failure.
const BACKOFF_MIN: Duration = Duration::from_millis(10);
const BACKOFF_MAX: Duration = Duration::from_secs(1);

/// Locks a mutex whose data stays consistent even if a holder panicked.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Detects `fork()`: a forked child holds a copy of every signer with the
/// same reservation, so it must not sign.
mod fork_guard {
    use std::sync::Once;
    use std::sync::atomic::{AtomicU64, Ordering};

    static GENERATION: AtomicU64 = AtomicU64::new(0);
    static REGISTER: Once = Once::new();

    extern "C" fn in_child() {
        GENERATION.fetch_add(1, Ordering::Relaxed);
    }

    /// Registers the handler (once) and returns the current generation.
    pub(super) fn register() -> u64 {
        REGISTER.call_once(|| {
            // SAFETY: registers a handler that only touches an atomic
            // (async-signal-safe), with no prepare/parent handlers.
            let rc = unsafe { libc::pthread_atfork(None, None, Some(in_child)) };
            assert_eq!(rc, 0, "pthread_atfork failed");
        });
        GENERATION.load(Ordering::Relaxed)
    }

    #[inline]
    pub(super) fn generation() -> u64 {
        GENERATION.load(Ordering::Relaxed)
    }
}

/// Serialized signature layers `1..d` for index `idx`.
fn upper_bytes(k: &KeyCtx, layers: &[Layer], idx: u64) -> Vec<u8> {
    let p = &k.params;
    let mut out = vec![0u8; (p.d as usize - 1) * p.layer_bytes()];
    let mut o = 0;
    for (j, l) in layers.iter().enumerate().skip(1) {
        for n in l
            .root_sig
            .iter()
            .chain(l.cur.auth_path(p.leaf_index(idx, j as u32)))
        {
            write_node(&mut out[o..], n);
            o += N;
        }
    }
    out
}

#[derive(Default)]
struct Wake {
    /// Work may be pending (set by `sign`).
    pending: bool,
    /// Maintenance threads waiting on `wake_cv`.
    parked: usize,
}

struct Reservation {
    next: u64,
    limit: u64,
    poisoned: bool,
    /// After a log error, background extension waits until then.
    retry_at: Option<Instant>,
    backoff: Duration,
}

struct Inner {
    k: KeyCtx,
    log: Box<dyn IndexLog>,
    cfg: SignerConfig,
    state: Mutex<State>,
    res: Mutex<Reservation>,
    advance_lock: Mutex<()>,
    wake: Mutex<Wake>,
    wake_cv: Condvar,
    /// Consumed chain-cache entries awaiting their wipe.
    wipe: Mutex<Vec<ChainSlot>>,
    /// `fork_guard` generation at creation.
    fork_gen: u64,
}

/// A stateful signer for one key. `Send + Sync`; share it with `Arc`.
/// Exactly one `Signer` may exist per key and index log.
pub struct Signer {
    inner: Arc<Inner>,
}

/// The log write [`Signer::new`] makes once the key has been checked.
#[derive(Clone, Copy)]
enum Initial {
    /// A fresh key: create the record (one reservation chunk).
    Create,
    /// Resume at the record's high-water mark.
    Resume,
    /// Disaster recovery: move the record (`None`: missing) up to the floor.
    Raise(Option<u64>),
}

/// Pieces picked up under the lock for one signature.
struct Parts {
    idx: u64,
    bottom: Arc<TreeNodes>,
    chains: Option<ChainSlot>,
    upper: Arc<Vec<u8>>,
}

impl Signer {
    /// Opens a signer for a key whose index log already has a record:
    /// signing resumes at the durable high-water mark (indices reserved but
    /// unused before a crash are skipped). Rebuilds all caches (parallel
    /// with the `rayon` feature).
    pub fn open(
        sk: &SecretKey,
        log: impl IndexLog + 'static,
        cfg: SignerConfig,
    ) -> Result<Self, Error> {
        let key_id = sk.public_key().key_id();
        let start = log.load(&key_id)?.ok_or(Error::UnknownKeyState)?;
        Self::new(sk, Box::new(log), cfg, start, Initial::Resume)
    }

    /// Disaster recovery: opens a signer at `max(log record, floor)`,
    /// creating the record if it is missing. The operator asserts that no
    /// index `>= floor` has ever been used (e.g. the floor comes from the
    /// highest index seen in published signatures plus a margin). Use only
    /// when the log was lost; [`Signer::open`] refuses keys without a record
    /// precisely so that a restored key cannot silently restart at 0.
    pub fn open_with_floor(
        sk: &SecretKey,
        log: impl IndexLog + 'static,
        cfg: SignerConfig,
        floor: u64,
    ) -> Result<Self, Error> {
        if floor >= sk.params.max_signatures() {
            return Err(Error::Exhausted);
        }
        let key_id = sk.public_key().key_id();
        let (start, initial) = match log.load(&key_id)? {
            Some(h) if h >= floor => (h, Initial::Resume),
            prev => (floor, Initial::Raise(prev)),
        };
        Self::new(sk, Box::new(log), cfg, start, initial)
    }

    /// Creates the index log record for a fresh key (fails if one exists)
    /// and opens a signer at index 0.
    pub fn create(
        sk: &SecretKey,
        log: impl IndexLog + 'static,
        cfg: SignerConfig,
    ) -> Result<Self, Error> {
        let key_id = sk.public_key().key_id();
        if let Some(current) = log.load(&key_id)? {
            return Err(Error::Log(LogError::Conflict {
                current: Some(current),
            }));
        }
        Self::new(sk, Box::new(log), cfg, 0, Initial::Create)
    }

    /// Rebuilds the caches for `start`, checks the secret key against its
    /// public key, and only then writes the log (`initial`).
    fn new(
        sk: &SecretKey,
        log: Box<dyn IndexLog>,
        mut cfg: SignerConfig,
        start: u64,
        initial: Initial,
    ) -> Result<Self, Error> {
        let params = sk.params;
        let fork_gen = fork_guard::register();
        cfg.reserve_chunk = cfg
            .reserve_chunk
            .clamp(1, (params.max_signatures() >> 8).max(1));
        cfg.reserve_low_water = cfg.reserve_low_water.min(cfg.reserve_chunk);
        if !cfg.block_on_reservation {
            // Only maintenance can refill an empty reservation in this mode.
            cfg.reserve_low_water = cfg.reserve_low_water.max(1);
        }
        if start >= params.max_signatures() {
            return Err(Error::Exhausted);
        }
        if let Some(s) = cfg.chain_stride
            && ![1, 2, 4, 8, 16].contains(&s)
        {
            return Err(Error::InvalidParams);
        }
        let pk = sk.public_key();
        let chunk = CHUNK_LEAVES.min(params.leaves_per_tree());
        let k = KeyCtx {
            params,
            key_id: pk.key_id(),
            pk,
            ctx: HashCtx::new(&sk.pub_seed),
            sctx: sk.secret_ctx(),
            stride: cfg.effective_stride(&params),
            lookahead: cfg.lookahead.max(2 * chunk).min(params.leaves_per_tree()),
            chunk,
        };
        let state = build_state(&k, start);
        // The key id comes from the public half, so a damaged SK_SEED still
        // finds the key's log record. Its top tree (already built above)
        // would not match the root: refuse before reserving or signing
        // anything, or every index it used would be burnt.
        if *state.layers[params.d as usize - 1].cur.root() != k.pk.root {
            return Err(Error::KeyMismatch);
        }
        let limit = match initial {
            Initial::Create => {
                log.advance(&k.key_id, None, cfg.reserve_chunk)?;
                cfg.reserve_chunk
            }
            Initial::Raise(prev) => {
                log.advance(&k.key_id, prev, start)?;
                start
            }
            Initial::Resume => start,
        };
        let inner = Arc::new(Inner {
            k,
            log,
            cfg,
            state: Mutex::new(state),
            res: Mutex::new(Reservation {
                next: start,
                limit,
                poisoned: false,
                retry_at: None,
                backoff: Duration::ZERO,
            }),
            advance_lock: Mutex::new(()),
            wake: Mutex::new(Wake::default()),
            wake_cv: Condvar::new(),
            wipe: Mutex::new(Vec::with_capacity(WIPE_QUEUE)),
            fork_gen,
        });
        let signer = Signer { inner };
        if !matches!(initial, Initial::Create) {
            // Reserve up front so the first signature does not wait on the log.
            signer.inner.extend(true)?;
        }
        Ok(signer)
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.inner.k.pk
    }

    pub fn params(&self) -> Params {
        self.inner.k.params
    }

    /// The next index that will be used.
    pub fn next_index(&self) -> u64 {
        lock(&self.inner.res).next
    }

    /// Signatures left before the key is exhausted.
    pub fn remaining(&self) -> u64 {
        self.inner.k.params.max_signatures() - self.next_index()
    }

    /// Durable high-water mark (indices below it may have been used).
    pub fn reserved_until(&self) -> u64 {
        lock(&self.inner.res).limit
    }

    /// Signs `msg`, consuming one index.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let mut sig = vec![0u8; self.inner.k.params.sig_bytes()];
        self.sign_into(msg, &mut sig)?;
        Ok(sig)
    }

    /// Signs `msg` into `out` (exactly `params().sig_bytes()` long) and
    /// returns the index used.
    pub fn sign_into(&self, msg: &[u8], out: &mut [u8]) -> Result<u64, Error> {
        let inner = &*self.inner;
        let k = &inner.k;
        if out.len() != k.params.sig_bytes() {
            return Err(Error::InvalidLength);
        }
        // Before any lock: in a forked child, a lock may be held forever by
        // a thread that does not exist there.
        if inner.forked() {
            return Err(Error::Poisoned);
        }
        let parts = {
            // A panic under the state lock (a bug) may have left the caches
            // inconsistent.
            let mut st = inner.state.lock().map_err(|_| Error::Poisoned)?;
            let idx = inner.take_index()?;
            st.pick_up(k, idx).map_err(|m| inner.fail(m))?
        };
        let idx = parts.idx;
        inner.assemble(msg, &parts, out);
        // Wiping a consumed chain-cache entry (up to 34 KiB of volatile
        // stores) is left to maintenance, off the signing path.
        if let Some(slot) = parts.chains {
            let mut q = lock(&inner.wipe);
            if q.len() < WIPE_QUEUE {
                q.push(slot);
            } else {
                drop(q);
                drop(slot);
            }
        }
        inner.kick();
        Ok(idx)
    }

    /// Runs one unit of background work (reservation extension, a 16-leaf
    /// chunk of a next tree, or a root signature). Returns `false` when
    /// there was nothing to do. A failed background log write is retried
    /// with backoff (10 ms doubling to 1 s); it surfaces as an error from
    /// `sign` only once the reservation runs out.
    pub fn maintain(&self) -> bool {
        self.inner.maintain()
    }

    /// Runs background work until none is left (or only a failing log
    /// extension is).
    pub fn maintain_all(&self) {
        while self.inner.maintain() {}
    }

    /// Starts a background thread running [`Signer::maintain`]; it stops
    /// when the handle is dropped.
    pub fn spawn_maintenance(&self) -> MaintenanceHandle {
        let inner = self.inner.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let thread = std::thread::Builder::new()
            .name("xmss-maintenance".into())
            .spawn(move || {
                while !stop2.load(Ordering::Acquire) {
                    if inner.maintain() {
                        continue;
                    }
                    let mut g = lock(&inner.wake);
                    if !g.pending {
                        g.parked += 1;
                        g = inner
                            .wake_cv
                            .wait_timeout_while(g, Duration::from_millis(100), |w| {
                                !w.pending && !stop2.load(Ordering::Acquire)
                            })
                            .unwrap_or_else(PoisonError::into_inner)
                            .0;
                        g.parked -= 1;
                    }
                    g.pending = false;
                }
            })
            .expect("spawn maintenance thread");
        MaintenanceHandle {
            stop,
            inner: self.inner.clone(),
            thread: Some(thread),
        }
    }
}

impl Inner {
    /// Whether this is a forked child of the process that made the signer.
    #[inline]
    fn forked(&self) -> bool {
        fork_guard::generation() != self.fork_gen
    }

    /// Poisons the signer after a failed consistency check.
    fn fail(&self, m: &'static str) -> Error {
        lock(&self.res).poisoned = true;
        Error::Internal(m)
    }

    /// Signals the maintenance thread; the futex wake only happens when it
    /// is actually parked.
    fn kick(&self) {
        let mut w = lock(&self.wake);
        w.pending = true;
        if w.parked > 0 {
            self.wake_cv.notify_one();
        }
    }

    /// Hands out the next index (caller holds the state lock, so indices
    /// are picked up in order).
    fn take_index(&self) -> Result<u64, Error> {
        loop {
            {
                let mut r = lock(&self.res);
                if r.poisoned {
                    return Err(Error::Poisoned);
                }
                if r.next >= self.k.params.max_signatures() {
                    return Err(Error::Exhausted);
                }
                if r.next < r.limit {
                    let i = r.next;
                    r.next += 1;
                    return Ok(i);
                }
            }
            if !self.cfg.block_on_reservation {
                self.kick();
                return Err(Error::ReservationUnavailable);
            }
            self.extend(true)?;
        }
    }

    /// Extends the reservation from the background if it is below the
    /// low-water mark and no backoff is pending. Returns whether the log
    /// advanced.
    fn extend_background(&self) -> bool {
        let want = {
            let r = lock(&self.res);
            !r.poisoned
                && r.limit < self.k.params.max_signatures()
                && r.limit - r.next < self.cfg.reserve_low_water
                && r.retry_at.is_none_or(|t| Instant::now() >= t)
        };
        want && matches!(self.extend(false), Ok(true))
    }

    /// Extends the durable reservation. With `urgent`, only if it is used
    /// up; otherwise only if it is below the low-water mark. Returns whether
    /// the log advanced.
    fn extend(&self, urgent: bool) -> Result<bool, Error> {
        // A forked child (e.g. calling `maintain`) must not move the
        // parent's log either.
        if self.forked() {
            return Err(Error::Poisoned);
        }
        let _g = lock(&self.advance_lock);
        let max = self.k.params.max_signatures();
        let (next, limit) = {
            let r = lock(&self.res);
            if r.poisoned {
                return Err(Error::Poisoned);
            }
            (r.next, r.limit)
        };
        let needed = if urgent {
            next >= limit
        } else {
            limit - next < self.cfg.reserve_low_water
        };
        if !needed {
            return Ok(false);
        }
        if limit >= max {
            return if urgent {
                Err(Error::Exhausted)
            } else {
                Ok(false)
            };
        }
        let new = limit.saturating_add(self.cfg.reserve_chunk).min(max);
        match self.log.advance(&self.k.key_id, Some(limit), new) {
            Ok(()) => {
                let mut r = lock(&self.res);
                r.limit = new;
                r.retry_at = None;
                r.backoff = Duration::ZERO;
                Ok(true)
            }
            Err(e @ (LogError::Conflict { .. } | LogError::WrongKey | LogError::Replaced)) => {
                lock(&self.res).poisoned = true;
                Err(Error::Log(e))
            }
            Err(e) => {
                let mut r = lock(&self.res);
                r.backoff = (r.backoff * 2).clamp(BACKOFF_MIN, BACKOFF_MAX);
                r.retry_at = Some(Instant::now() + r.backoff);
                Err(if urgent {
                    Error::Log(e)
                } else {
                    Error::ReservationUnavailable
                })
            }
        }
    }

    fn maintain(&self) -> bool {
        drop(std::mem::take(&mut *lock(&self.wipe)));
        let extended = self.extend_background();
        // A poisoned state lock: `sign` reports it; nothing to maintain.
        let Ok(mut st) = self.state.lock() else {
            return extended;
        };
        let job = st.next_job(&self.k);
        drop(st);
        let Some(job) = job else { return extended };
        let mut s = Scratch::default();
        let r = self.k.run(job, &mut s);
        if let Ok(mut st) = self.state.lock() {
            st.commit(&self.k, r, &mut s);
        }
        true
    }

    /// Builds the signature from the picked-up pieces (no lock held).
    fn assemble(&self, msg: &[u8], parts: &Parts, out: &mut [u8]) {
        let k = &self.k;
        let p = &k.params;
        let idx = parts.idx;
        let ib = p.index_bytes();
        for (i, b) in out[..ib].iter_mut().enumerate() {
            *b = (idx >> (8 * (ib - 1 - i))) as u8;
        }
        let r = k.sctx.randomizer(idx);
        write_node(&mut out[ib..], &r);
        let digest = hash_message(&r, &k.pk.root, idx, msg);
        let digits = wots_digits(&digest);
        let tree = p.tree_index(idx, 0);
        let leaf = p.leaf_index(idx, 0);
        let mut s = Scratch::default();
        let wsig = match (&parts.chains, k.stride) {
            (Some(slot), Some(stride)) => {
                let per = k.per_chain();
                let mut vals = vec![[0u32; 8]; WOTS_LEN];
                let mut pos = [0u8; WOTS_LEN];
                for i in 0..WOTS_LEN {
                    let si = (digits[i] / stride) as usize;
                    vals[i] = *slot.get(i, si, per);
                    pos[i] = si as u8 * stride;
                }
                wots::advance_to(&k.ctx, 0, tree, leaf, &mut vals, &pos, &digits, &mut s);
                vals
            }
            _ => wots::sign(&k.ctx, &k.sctx, 0, tree, leaf, &digest, &mut s),
        };
        let mut o = ib + N;
        for n in wsig.iter().chain(parts.bottom.auth_path(leaf)) {
            write_node(&mut out[o..], n);
            o += N;
        }
        out[o..].copy_from_slice(&parts.upper);
    }
}

/// Computes every cache for signing from index `start`.
fn build_state(k: &KeyCtx, start: u64) -> State {
    let p = &k.params;
    let d = p.d as usize;
    let h = p.tree_height();
    let leaf0 = p.leaf_index(start, 0);
    let mut cur_chains: Vec<Option<ChainSlot>> = (0..p.leaves_per_tree()).map(|_| None).collect();
    let mut layers: Vec<Layer> = Vec::with_capacity(d);
    for j in 0..d {
        let t = p.tree_index(start, j as u32);
        let capture = (j == 0).then_some(()).and(k.stride).map(|stride| Capture {
            stride,
            from_leaf: leaf0,
        });
        let (nodes, slots) = tree::full_tree(&k.ctx, &k.sctx, h, j as u32, t, capture);
        for (leaf, slot) in slots {
            cur_chains[leaf as usize] = Some(slot);
        }
        layers.push(Layer {
            cur: Arc::new(nodes),
            cur_tree: t,
            next: (t + 1 < p.trees_at_layer(j as u32)).then(|| Builder::new(k, t + 1)),
            root_sig: Vec::new(),
            next_root_sig: None,
            root_sig_in_flight: None,
        });
    }
    let mut s = Scratch::default();
    for j in 1..d {
        let below = layers[j - 1].cur_tree;
        let msg = *layers[j - 1].cur.root();
        if let JobResult::RootSig { sig, .. } = k.run(
            Job::RootSig {
                layer: j as u32,
                below_tree: below,
                msg,
            },
            &mut s,
        ) {
            layers[j].root_sig = sig;
        }
    }
    let upper = Arc::new(upper_bytes(k, &layers, start));
    State {
        layers,
        cur_chains,
        next_chains: (0..p.leaves_per_tree()).map(|_| None).collect(),
        consumed: leaf0,
        upper,
    }
}

/// Stops the background maintenance thread when dropped.
pub struct MaintenanceHandle {
    stop: Arc<AtomicBool>,
    inner: Arc<Inner>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for MaintenanceHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // Wake every parked thread: with several handles, `notify_one` could
        // pick a thread other than this handle's.
        lock(&self.inner.wake).pending = true;
        self.inner.wake_cv.notify_all();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemoryIndexLog;

    /// A 16-index key with 4-leaf subtrees and a full chain cache.
    fn signer() -> Signer {
        let p = Params::custom(4, 2).unwrap();
        let sk = SecretKey::from_seeds(p, &[1; N], &[2; N], &[3; N]);
        let cfg = SignerConfig {
            chain_stride: Some(1),
            ..Default::default()
        };
        Signer::create(&sk, MemoryIndexLog::new(), cfg).unwrap()
    }

    fn corrupt(s: &Signer, f: impl FnOnce(&mut State)) {
        f(&mut s.inner.state.lock().unwrap());
    }

    /// The next signature fails the check without writing anything, and the
    /// signer stays poisoned.
    fn assert_refuses(s: &Signer) {
        let mut out = vec![0u8; s.params().sig_bytes()];
        let r = s.sign_into(b"m", &mut out);
        assert!(matches!(r, Err(Error::Internal(_))), "{r:?}");
        assert!(out.iter().all(|&b| b == 0), "signature bytes were written");
        assert!(matches!(s.sign(b"m"), Err(Error::Poisoned)));
    }

    #[test]
    fn chain_cache_entry_of_another_key_is_refused() {
        let s = signer();
        corrupt(&s, |st| st.cur_chains.swap(0, 1));
        assert_refuses(&s);
    }

    #[test]
    fn chain_cache_entry_of_another_tree_is_refused() {
        let s = signer();
        s.sign(b"m").unwrap();
        // The entry of leaf 1 of the next bottom tree, in leaf 1's place.
        corrupt(&s, |st| {
            let (cur, next) = (&mut st.cur_chains, &mut st.next_chains);
            let k = &s.inner.k;
            next[1] = tree::leaves(
                &k.ctx,
                &k.sctx,
                0,
                1,
                1,
                1,
                k.capture_for(0),
                &mut Scratch::default(),
            )
            .1
            .pop()
            .map(|(_, slot)| slot);
            std::mem::swap(&mut cur[1], &mut next[1]);
        });
        assert_refuses(&s);
    }

    #[test]
    fn next_tree_for_another_index_is_refused() {
        let s = signer();
        for _ in 0..4 {
            s.sign(b"m").unwrap();
        }
        // Index 4 rolls the bottom layer over to tree 1.
        corrupt(&s, |st| st.layers[0].next.as_mut().unwrap().tree = 2);
        assert_refuses(&s);
    }

    #[test]
    fn rollover_by_other_than_one_tree_is_refused() {
        let s = signer();
        // Index 0 needs bottom tree 0. The layer claims to be at tree 2, with
        // tree 0 under construction: the next tree matches the index, only
        // the step does not.
        corrupt(&s, |st| {
            st.layers[0].cur_tree = 2;
            st.layers[0].next.as_mut().unwrap().tree = 0;
        });
        assert_refuses(&s);
    }
}
