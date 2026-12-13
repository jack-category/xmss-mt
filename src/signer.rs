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

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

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
    /// Indices reserved per durable log write.
    pub reserve_chunk: u64,
    /// Background maintenance extends the reservation when fewer than this
    /// many reserved indices remain.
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
    root_sig_in_flight: bool,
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
                && !hi[0].root_sig_in_flight
            {
                hi[0].root_sig_in_flight = true;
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
            if j == 0 && k.stride.is_some() && end > consumed + k.lookahead {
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
                self.layers[j].root_sig_in_flight = false;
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

    /// Makes the caches serve index `idx` (rolling trees over, finishing
    /// them synchronously if maintenance fell behind).
    fn ensure_ready(&mut self, k: &KeyCtx, idx: u64, s: &mut Scratch) {
        let p = &k.params;
        let mut rolled = false;
        for j in 0..p.d as usize {
            let t = p.tree_index(idx, j as u32);
            if self.layers[j].cur_tree == t {
                continue;
            }
            debug_assert_eq!(
                t,
                self.layers[j].cur_tree + 1,
                "indices advance one at a time"
            );
            rolled = true;
            let mut b = self.layers[j]
                .next
                .take()
                .expect("next tree exists while indices remain");
            debug_assert_eq!(b.tree, t);
            if !b.complete {
                // Maintenance fell behind: finish the tree here.
                for c in 0..b.chunks.len() {
                    if b.chunks[c] != ChunkState::Done {
                        let first = c as u32 * k.chunk;
                        let ch = tree::chunk(
                            &k.ctx,
                            &k.sctx,
                            j as u32,
                            t,
                            first,
                            k.chunk,
                            k.capture_for(j as u32),
                            s,
                        );
                        for (lv, row) in ch.rows.iter().enumerate() {
                            for (i, v) in row.iter().enumerate() {
                                b.put(lv as u32, (first >> lv) + i as u32, *v);
                            }
                        }
                        b.chunks[c] = ChunkState::Done;
                        if j == 0 {
                            for (leaf, slot) in ch.slots {
                                self.next_chains[leaf as usize] = Some(slot);
                            }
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
                up.root_sig_in_flight = false;
            }
        }
        if rolled {
            self.upper = Arc::new(upper_bytes(k, &self.layers, idx));
        }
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
    /// The maintenance thread is waiting on `wake_cv`.
    parked: bool,
}

struct Reservation {
    next: u64,
    limit: u64,
    poisoned: bool,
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
}

/// A stateful signer for one key. `Send + Sync`; share it with `Arc`.
/// Exactly one `Signer` may exist per key and index log.
pub struct Signer {
    inner: Arc<Inner>,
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
        Self::new(sk, Box::new(log), cfg, start, false)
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
        let key_id = sk.public_key().key_id();
        let start = match log.load(&key_id)? {
            Some(h) if h >= floor => h,
            Some(h) => {
                log.advance(&key_id, Some(h), floor)?;
                floor
            }
            None => {
                log.advance(&key_id, None, floor)?;
                floor
            }
        };
        Self::new(sk, Box::new(log), cfg, start, false)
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
        Self::new(sk, Box::new(log), cfg, 0, true)
    }

    fn new(
        sk: &SecretKey,
        log: Box<dyn IndexLog>,
        cfg: SignerConfig,
        start: u64,
        create: bool,
    ) -> Result<Self, Error> {
        let params = sk.params;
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
            lookahead: cfg.lookahead.max(2 * chunk),
            chunk,
        };
        let state = build_state(&k, start);
        if create {
            let first = cfg.reserve_chunk.clamp(1, params.max_signatures());
            log.advance(&k.key_id, None, first)?;
        }
        let limit = if create {
            cfg.reserve_chunk.clamp(1, params.max_signatures())
        } else {
            start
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
            }),
            advance_lock: Mutex::new(()),
            wake: Mutex::new(Wake::default()),
            wake_cv: Condvar::new(),
            wipe: Mutex::new(Vec::new()),
        });
        let signer = Signer { inner };
        if !create {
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
        self.inner.res.lock().unwrap().next
    }

    /// Signatures left before the key is exhausted.
    pub fn remaining(&self) -> u64 {
        self.inner.k.params.max_signatures() - self.next_index()
    }

    /// Durable high-water mark (indices below it may have been used).
    pub fn reserved_until(&self) -> u64 {
        self.inner.res.lock().unwrap().limit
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
        let parts = {
            let mut st = inner.state.lock().unwrap();
            let idx = inner.take_index()?;
            let mut s = Scratch::default();
            st.ensure_ready(k, idx, &mut s);
            let leaf = k.params.leaf_index(idx, 0);
            let chains = st.cur_chains.get_mut(leaf as usize).and_then(Option::take);
            st.consumed = st.consumed.max(leaf + 1);
            Parts {
                idx,
                bottom: st.layers[0].cur.clone(),
                chains,
                upper: st.upper.clone(),
            }
        };
        let idx = parts.idx;
        inner.assemble(msg, &parts, out);
        // Wiping a consumed chain-cache entry (up to 34 KiB of volatile
        // stores) is left to maintenance, off the signing path.
        if let Some(slot) = parts.chains {
            let mut q = inner.wipe.lock().unwrap();
            q.push(slot);
            if q.len() > 256 {
                q.clear();
            }
        }
        inner.kick();
        Ok(idx)
    }

    /// Runs one unit of background work (reservation extension, a 16-leaf
    /// chunk of a next tree, or a root signature). Returns `false` when
    /// there was nothing to do.
    pub fn maintain(&self) -> bool {
        self.inner.maintain()
    }

    /// Runs background work until none is left.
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
                    let mut g = inner.wake.lock().unwrap();
                    if !g.pending {
                        g.parked = true;
                        g = inner
                            .wake_cv
                            .wait_timeout_while(g, Duration::from_millis(100), |w| {
                                !w.pending && !stop2.load(Ordering::Acquire)
                            })
                            .unwrap()
                            .0;
                        g.parked = false;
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
    /// Signals the maintenance thread; the futex wake only happens when it
    /// is actually parked.
    fn kick(&self) {
        let mut w = self.wake.lock().unwrap();
        w.pending = true;
        if w.parked {
            self.wake_cv.notify_one();
        }
    }

    /// Hands out the next index (caller holds the state lock, so indices
    /// are picked up in order).
    fn take_index(&self) -> Result<u64, Error> {
        loop {
            {
                let mut r = self.res.lock().unwrap();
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

    /// Extends the durable reservation. With `urgent`, only if it is used
    /// up; otherwise only if it is below the low-water mark.
    fn extend(&self, urgent: bool) -> Result<(), Error> {
        let _g = self.advance_lock.lock().unwrap();
        let max = self.k.params.max_signatures();
        let (next, limit) = {
            let r = self.res.lock().unwrap();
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
        if !needed || limit >= max {
            return if urgent && next >= limit {
                Err(Error::Exhausted)
            } else {
                Ok(())
            };
        }
        let new = limit.saturating_add(self.cfg.reserve_chunk.max(1)).min(max);
        match self.log.advance(&self.k.key_id, Some(limit), new) {
            Ok(()) => {
                self.res.lock().unwrap().limit = new;
                Ok(())
            }
            Err(e @ (LogError::Conflict { .. } | LogError::WrongKey)) => {
                self.res.lock().unwrap().poisoned = true;
                Err(Error::Log(e))
            }
            Err(e) => Err(if urgent {
                Error::Log(e)
            } else {
                Error::ReservationUnavailable
            }),
        }
    }

    fn maintain(&self) -> bool {
        let wiped = std::mem::take(&mut *self.wipe.lock().unwrap());
        drop(wiped);
        let reserved = {
            let r = self.res.lock().unwrap();
            !r.poisoned
                && r.limit < self.k.params.max_signatures()
                && r.limit - r.next < self.cfg.reserve_low_water
        };
        if reserved {
            let _ = self.extend(false);
        }
        let job = self.lock_state().next_job(&self.k);
        let Some(job) = job else { return reserved };
        let mut s = Scratch::default();
        let r = self.k.run(job, &mut s);
        self.lock_state().commit(&self.k, r, &mut s);
        true
    }

    fn lock_state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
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
            root_sig_in_flight: false,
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
        self.inner.kick();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
