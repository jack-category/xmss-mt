# XMSS^MT (RFC 8391, SHA-256, n = 32, w = 16): design

> **Implementation status (2026-12-13):** implemented as described in [XMSS.md](XMSS.md), which
> also has measured numbers. Traversal is option (c) (subtree caching plus bottom-layer chain
> cache), the WAL hook is `IndexLog`, and the per-key `Verifier` caches upper layers.

Status: proposal, for review. Scope: keygen, sign and verify for the eight XMSSMT-SHA2_*_256
parameter sets, a stateful signer with a WAL hook, and batch-SIMD hashing on AMD Zen4/Zen5
servers. Out of scope: PKCS#8, X.509, other hash functions.

All performance figures are **formulas evaluated with placeholder cycle costs** (c16 = 50 Zen4 /
25 Zen5 cycles per compression per lane, c_ni = 130, 4.5 GHz, 90% 16-core efficiency). The
compression counts are exact. When `docs/BATCH_HASH.md` has measured numbers, re-evaluate the
formulas in [design-params.md](design-params.md) §6.1 (script in the appendix).

## Document map

| file | sections |
|---|---|
| this file | summary of recommendations, 7 (Rust layout, API, threading), 8 (tests), 9 (open questions), references |
| [design-spec.md](design-spec.md) | 1 spec digest at word level, with the compression structure of each function; 2 SK derivation |
| [design-traversal.md](design-traversal.md) | 3 traversal: BDS vs full subtree caching vs chain caching; 4 exposing batch width (keygen, sign, verify, batch verify) |
| [design-state.md](design-state.md) | 5 state persistence: SP 800-208 requirements, the `IndexLog` WAL hook, crash loss, rebuild cost, concurrency, exhaustion, zeroization |
| [design-params.md](design-params.md) | 6 parameter table, memory, wall-clock formulas and tables for Zen4/Zen5 placeholders |
| [design-appendix-scripts.md](design-appendix-scripts.md) | the Python cost model and the BDS control-flow simulator behind the numbers |

The test-vector work lives in the teammate-owned [TEST_VECTORS.md](TEST_VECTORS.md) and
`tests/vectors/`. The batch SHA-256 layer lives in `src/sha256/` and `docs/BATCH_HASH.md`. This
design references both and changes neither.

## Summary of recommendations

1. **Byte-exact RFC 8391**, including the errata fixes that do not change bytes. Every hash call
   is expressed as SHA-256 compressions over `[u32; 16]` blocks with three cached midstates
   (PUB_SEED, SK_SEED, SK_PRF). That gives exact unit costs: leaf = 4550 compressions,
   H = 6, F = 4, and a WOTS signature averages 2130 (design-spec.md §1.4).
2. **SK derivation: SP 800-208 `PRF_keygen`** with one SK_SEED and one SK_PRF, exactly as
   xmss-reference has done since 2020-05-11 (commit 3e28db2, PR #9) and as liboqs does. This is
   the only variant with XMSS^MT KATs, and it keeps every signature a deterministic function of
   (seeds, idx). Seeds are drawn in the order SK_SEED ‖ SK_PRF ‖ PUB_SEED. A per-(layer, tree)
   seed seam is kept in case strict SP 800-208 §6.2 per-tree seeds are required (open question
   Q2). The key file holds seeds and root, **never the index** (design-spec.md §2).
3. **Traversal: full subtree caching plus a bottom-layer WOTS chain cache**, option (c), with a
   configurable chain stride s ∈ {1, 2, 4, 8, 16} (s = 16 is plain subtree caching (b)).
   **Not BDS by default.** For 60/6, (c1) costs 4.57 K compressions per signature (the floor:
   one leaf per signature), about 0.2 µs on the critical path and 34 MiB per key. BDS with the
   reference schedule costs 24.9 K average and 55.8 K worst, all sequential. BDS stays an optional
   later `Traversal` for memory-constrained deployments. If we build it, it follows HRB13's
   schedule, not a port of `xmss_core_fast.c`: my simulation of the reference schedule produces
   **invalid signatures for 40/8 and 60/12 after 2^20 signatures**, which looks like a one-line
   bug also present in liboqs. This is unconfirmed against the C code (design-traversal.md §3.1,
   §3.5).
4. **Parameter set: 60/6**, or 40/4 if 2^40 signatures suffice. It balances signature size
   (14.8 KB), keygen (22 ms on 16 cores), restart (≤ 40 ms), verify (194 µs, or 87 K/s batched)
   and memory. The h' = 20 sets cost seconds to minutes of keygen and restart. The h' = 5 sets
   double signature size and verify time (design-params.md §6.6).
5. **WAL hook:** a two-method trait, `IndexLog { recover(key_id), advance(Reservation{prev,
   reserved_until}) }`, where `advance` is a durable compare-and-set of a high-water mark. The
   signer reserves indices in chunks, with group commit and background pre-reservation, so the
   log is off the critical path. A signature is released only for an index below the durable
   mark. A crash loses at most `chunk + low_water` indices and never reuses one. A ready-made
   `FileIndexLog` (flock, A/B slots, fdatasync) covers the common case (design-state.md §5.3).
6. **Batching:** the XMSS layer always presents wide, homogeneous batches and lets the hash
   planner pick kernels. Keygen and background work use groups of 16 leaves (1072 chains, i.e.
   exactly 67 x16 batches with every chain 15 steps long). Signing with stride s > 1 and
   verification use ragged chains with lane refill. `sign_batch` and `verify_batch` widen the
   batches further. A `Verifier` memoizes the upper layers per key (design-traversal.md §4).
7. **Threads:** the XMSS layer owns parallelism, one executor per process shared by all keys. The
   hash layer is always called single-threaded inside XMSS tasks (`Planner::global()`). Signing
   runs on the caller's thread. Leaf building runs on a bounded, prioritized maintenance pool
   (§7.4).

Headline numbers (Zen4 placeholders; full tables in design-params.md §6.2 to §6.5):

| set | sig bytes | keygen 16c | sign compr. BDS / (b) / (c1) | sign 16c (c1) | memory BDS / (b) / (c1) | verify compr. | verify lat. / 16c batched | restart worst 16c | lifetime at (c1) max |
|---|---|---|---|---|---|---|---|---|---|
| 20/2 | 4963 | 7.2 ms | 13.5 K / 6696 / 4567 | 284 K/s | 28 KiB / 196 KiB / 33.7 MiB | 4963 | 65 µs / 261 K/s | 10.8 ms | 3.7 s |
| 20/4 | 9251 | 0.45 ms | 14.2 K / 6906 / 4776 | 271 K/s | 11 KiB / 26 KiB / 1.1 MiB | 9803 | 127 µs / 132 K/s | 0.8 ms | 3.9 s |
| 40/2 | 5605 | 7.4 s | 36.3 K / 6690 / n/a | 194 K/s (b) | 32 KiB / 192 MiB / n/a | 5083 | 67 µs / 255 K/s | 11.1 s | 66 days (b) |
| 40/4 | 9893 | 14.4 ms | 22.1 K / 6696 / 4567 | 284 K/s | 16 KiB / 460 KiB / 33.9 MiB | 9923 | 129 µs / 131 K/s | 25 ms | 45 days |
| 40/8 | 18469 | 0.9 ms | 14.2 K / 6906 / 4776 | 271 K/s | 24 KiB / 59 KiB / 1.1 MiB | 19.6 K | 255 µs / 66 K/s | 1.7 ms | 47 days |
| 60/3 | 8392 | 11.1 s | 40.7 K / 6690 / n/a | 194 K/s (b) | 24 KiB / 320 MiB / n/a | 7623 | 100 µs / 170 K/s | 18.4 s | 1.9e5 years (b) |
| **60/6** | **14824** | **21.6 ms** | 24.9 K / 6696 / **4567** | **284 K/s** | 24 KiB / 725 KiB / **34.2 MiB** | 14.9 K | **194 µs / 87 K/s** | **40 ms** | 1.3e5 years |
| 60/12 | 27688 | 1.3 ms | 14.3 K / 6906 / 4776 | 271 K/s | 37 KiB / 91 KiB / 1.1 MiB | 29.4 K | 382 µs / 44 K/s | 2.6 ms | 1.3e5 years |

"n/a": the chain cache needs about 34 GiB per key at h' = 20. Zen5 placeholders roughly halve
every time (for example, 60/6 keygen 10.8 ms, (c1) 568 K sig/s). Signing latency under (c1) is
≈0.2 µs plus the WAL wait when no reservation is already durable. Under (b) it is ≈27 µs. Under
BDS it is 280 µs average and 620 µs worst for 60/6.

## 7. Rust module layout, public API and threading

### 7.1 Module layout

```
src/
  lib.rs              re-exports the public API below
  sha256/             (teammate) scalar, SHA-NI x1..x4, AVX-512 x4/x8/x16, hybrid kernels, planner
  params.rs           ParamSet: OIDs, h, d, h', byte sizes, max signatures
  address.rs          Adrs([u32; 8]) with typed constructors: ots(), ltree(), hash_tree()
                      (no setType-without-zeroing pitfall, design-spec.md §1.3)
  hashes.rs           word-level PRF, PRF_keygen, F, H, H_msg and the three midstates
  kernels.rs          fused SoA x16 kernels: WOTS chain steps (PRF key + PRF mask + F),
                      L-tree / tree H levels, built on the sha256 SoA compression primitive
  wots.rs             base_w + checksum, chains (batched, ragged with lane refill), sign, pk_from_sig
  ltree.rs, tree.rs   L-tree, leaf groups of 16, treehash stack, auth paths, root_from_sig
  keys.rs             PublicKey, SecretKey, KeygenSeeds, KeyId, encodings
  signature.rs        Signature (owned) and SignatureRef (parsed view)
  sign.rs             signature assembly from a traversal snapshot
  verify.rs           verify, verify_batch, Verifier (upper-layer memo)
  traversal/
    mod.rs            internal Traversal trait, tree snapshots, readiness latches
    cached.rs         (b)/(c): full subtrees + chain-cache slab with stride s
    bds.rs            later, behind feature "bds": HRB13 schedule
  state/
    mod.rs            IndexLog, Reservation, ReservePolicy, LogError, reservation state machine
    file_log.rs       FileIndexLog
    artifacts.rs      root-signature artifact store ("sign each root once", design-state.md §5.6)
  exec.rs             Executor, maintenance scheduler (priority queue of leaf-group jobs)
  secret.rs           zeroizing buffers, mmap slab (MADV_DONTDUMP / WIPEONFORK, optional mlock)
  error.rs
  hazmat.rs           feature "hazmat": stateless sign_at(idx), building blocks for vector tests
```

Coordination point with the hash layer (open question Q15): the fused chain and L-tree kernels
need the 16-lane SoA compression with per-lane activity masks (for lane refill) and a way to
mark buffers as secret so planner scratch gets wiped. I propose these kernels live in
`kernels.rs` on the XMSS side, on top of an SoA primitive exported by `sha256`. Generic batches
(H_msg, address-only precompute, verify stages) go through `sha256::compress_batch` or a
`Planner`.

### 7.2 Public API sketch

```rust
// ---- parameters and keys ----
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamSet { Sha2_20_2, Sha2_20_4, Sha2_40_2, Sha2_40_4, Sha2_40_8, Sha2_60_3, Sha2_60_6, Sha2_60_12 }
impl ParamSet {
    pub const fn oid(self) -> u32;                 // RFC 8391 Table 5 / IANA: 0x01..0x08
    pub fn from_oid(oid: u32) -> Option<Self>;
    pub const fn height(self) -> u32;              // h
    pub const fn layers(self) -> u32;              // d
    pub const fn signature_bytes(self) -> usize;   // ceil(h/8) + 32 + d(67 + h')32
    pub const fn max_signatures(self) -> u64;      // 2^h (all indices 0..2^h-1 are usable)
}

pub struct PublicKey { /* params, root, pub_seed */ }
impl PublicKey {
    pub fn to_bytes(&self) -> [u8; 68];            // OID (BE u32) || root || PUB_SEED
    pub fn from_bytes(b: &[u8]) -> Result<Self, ParseError>;
    pub fn params(&self) -> ParamSet;
    pub fn key_id(&self) -> KeyId;                 // SHA-256("xmss-mt key id v1" || pk)
}

/// Seeds and root only; no index, no traversal state. Not Clone; Debug is redacted; zeroized on drop.
pub struct SecretKey { /* params, sk_seed, sk_prf, pub_seed, root (Zeroizing) */ }
impl SecretKey {
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>>;  // "XMSSMTSK" | ver | OID | seeds | root | key_id | checksum
    pub fn from_bytes(b: &[u8]) -> Result<Self, ParseError>;
    pub fn public_key(&self) -> PublicKey;
}

/// For KATs and deterministic tests: SK_SEED || SK_PRF || PUB_SEED (xmss-reference/liboqs order).
pub struct KeygenSeeds { /* 3 x Zeroizing<[u8; 32]> */ }
impl KeygenSeeds { pub fn from_bytes(b: &[u8; 96]) -> Self; }

pub struct KeygenOptions { pub executor: Option<Executor> }

/// Generates a key and writes its initial record to `log`, so a later `Signer::open` can
/// tell a new key from a key whose log was lost (design-state.md §5.3).
pub fn keygen<L: IndexLog>(params: ParamSet, rng: &mut impl CryptoRngCore, log: &L,
                           opts: &KeygenOptions) -> Result<(SecretKey, PublicKey), Error>;
pub fn keygen_from_seeds<L: IndexLog>(params: ParamSet, seeds: &KeygenSeeds, log: &L,
                                      opts: &KeygenOptions) -> Result<(SecretKey, PublicKey), Error>;

// ---- the WAL hook (full definition in design-state.md §5.3) ----
pub trait IndexLog: Send + Sync + 'static {
    fn recover(&self, key: &KeyId) -> Result<Option<u64>, LogError>;
    fn advance(&self, r: &Reservation) -> Result<(), LogError>;  // durable CAS prev -> reserved_until
}
pub struct FileIndexLog { /* one file per key, flock'ed */ }
/// Adapter for applications with their own WAL: two closures instead of a trait impl.
pub fn index_log_fn<R, A>(recover: R, advance: A) -> impl IndexLog
where R: Fn(&KeyId) -> Result<Option<u64>, LogError> + Send + Sync + 'static,
      A: Fn(&Reservation) -> Result<(), LogError> + Send + Sync + 'static;

// ---- signing ----
pub enum Traversal {
    Cached { chain_stride: u8 },   // 1, 2, 4, 8 or 16; default 1 for h' <= 10, 16 for h' = 20
    #[cfg(feature = "bds")] Bds { k: u8 },
}
pub struct SignerConfig {
    pub traversal: Traversal,
    pub reserve: ReservePolicy,          // chunk, low_water, warn_remaining
    pub executor: Option<Executor>,      // None = the process-wide default
    pub maintenance_threads: usize,      // cap for background leaf building; default min(cores, 4)
    pub ready_trees_ahead: u32,          // complete bottom trees kept ready (burst absorption); default 1
    pub precompute_window: u64,          // r and H_msg prefix precomputed for reserved indices
    pub verify_before_release: bool,     // default false (design-state.md §5.6)
    pub artifacts: Option<Box<dyn ArtifactStore>>, // persisted root signatures; default: file next to the log
    pub on_event: Option<Box<dyn Fn(SignerEvent) + Send + Sync>>, // warn_remaining, lag, log errors
}

pub struct Signer<L: IndexLog> { /* Arc'd shared state */ }
impl<L: IndexLog> Signer<L> {
    /// recover() the high-water mark, rebuild caches for that index in parallel (40 ms worst for
    /// 60/6 on 16 cores), check stored root signatures. `None` from recover() is UnknownKeyState.
    pub fn open(sk: SecretKey, log: L, cfg: SignerConfig) -> Result<Self, Error>;
    /// Operator override for disaster recovery: start at max(recovered, floor).
    pub fn open_with_floor(sk: SecretKey, log: L, cfg: SignerConfig, floor: u64) -> Result<Self, Error>;

    pub fn sign(&self, msg: &[u8]) -> Result<Signature, Error>;                // &self: Sync, many threads
    pub fn sign_into(&self, msg: &[u8], out: &mut [u8]) -> Result<u64, Error>; // returns idx used
    pub fn sign_batch(&self, msgs: &[&[u8]]) -> Result<Vec<Signature>, Error>; // consecutive indices

    pub fn public_key(&self) -> &PublicKey;
    pub fn remaining(&self) -> u64;                   // 2^h - next index
    pub fn reserve_ahead(&self, n: u64) -> Result<(), Error>; // force a durable reservation now
    pub fn status(&self) -> SignerStatus;             // next, durable limit, tree readiness, lag
}
// Drop wipes all secrets. Reserved but unused indices are burned, never handed back.

pub struct Signature { /* params, Box<[u8]> */ }
impl Signature { pub fn index(&self) -> u64; pub fn as_bytes(&self) -> &[u8]; }

// ---- verification (stateless, constant-time not required: all inputs are public) ----
pub fn verify(pk: &PublicKey, msg: &[u8], sig: &[u8]) -> Result<(), VerifyError>;
pub fn verify_batch(items: &[(&PublicKey, &[u8], &[u8])], exec: Option<&Executor>) -> Vec<Result<(), VerifyError>>;
pub struct Verifier { /* pk + bounded memo of upper-layer results */ }
impl Verifier {
    pub fn new(pk: PublicKey, memo_entries: usize) -> Self;
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), VerifyError>;
    pub fn verify_batch(&self, items: &[(&[u8], &[u8])]) -> Vec<Result<(), VerifyError>>;
}

// ---- errors ----
pub enum Error {
    Exhausted,                  // all 2^h indices used; secrets already wiped
    LogUnavailable(LogError),   // could not extend the durable window; signing stops until it can
    Poisoned,                   // a Conflict from advance(), a fork, or a fault check failed; permanent
    UnknownKeyState,            // existing key, but the log has no record for it
    InvalidKey(ParseError),
    NotReady,                   // only with a fail-fast policy: the needed tree is still being built
    Fault,                      // stored root signature does not match the rebuilt root
}
pub enum VerifyError { Invalid, Malformed /* length, OID, idx >= 2^h */ }
```

Notes:

- `Signer` is the only path to a signature on a real key. There is no `sign(&mut SecretKey, idx)`.
  Stateless `hazmat::sign_at(sk, idx, msg)` exists behind a feature named to discourage use, for
  KATs and differential tests. It builds d trees per call (28 M compressions for 60/6).
- `hazmat::seeds_from_reference_sk(bytes)` parses the 4 + ceil(h/8) + 128-byte prefix of an
  xmss-reference/liboqs secret key for KAT tests. It does not import the key as a live key
  (design-spec.md §2, point 5).
- The library API is synchronous. `open` blocks for milliseconds. `sign` can block on `advance`
  (only if the durable window runs out) or on tree readiness (only if signing outruns the
  maintenance pool). Async callers use `spawn_blocking`, or size `ReservePolicy` and
  `maintenance_threads` so that neither happens in steady state.
- `unsafe` stays inside `sha256/`, `kernels.rs` and `secret.rs` (mmap/madvise).

### 7.3 Internal structure of the signer (traversal (c))

```
SignerShared {
  next: AtomicU64, limit: AtomicU64,                 // index allocation (design-state.md §5.3)
  reserve: Mutex<ReserveState> + Condvar,            // slow path / group commit
  layers: [ArcSwap<TreeSnapshot>; d],                // current tree per layer: nodes (public) + root sig
  next_trees: [Mutex<TreeBuilder>; d],               // NEXT_i under construction
  chain_slab: SecretSlab,                            // bottom-layer chain cache, 2^h' + lookahead slots
  slot_of_leaf: [AtomicU32; ...],                    // leaf -> slot, released after use
  precomp: RingBuffer<(r, hmsg_midstate)>,           // for reserved indices
  maint: Arc<MaintenanceQueue>,
}
sign(msg):
  i = allocate()                                     // fetch_add inside the durable window
  snap = snapshots for tree(i) at each layer         // waits on readiness latch if not built yet
  r, ms = precomp[i] or compute                      // 1 + 2 compressions
  M' = H_msg finish(ms, msg)                         // 1+ compressions (message-dependent)
  copy: idx, r, layer-0 chain values at base_w(M') from slot(i) (or ≤ s−1 F steps per chain),
        auth paths, cached upper-layer root signatures
  wipe slot(i); enqueue maintenance if behind
  return signature
```

### 7.4 Multithreading and avoiding oversubscription

There are three kinds of work:

| kind | when | volume (60/6) | where it runs |
|---|---|---|---|
| burst | keygen, `open`/restart | d·2^h'/16 = 384 leaf-group tasks, 28 M compressions | executor, all workers |
| steady background | NEXT_0 at ≈1 leaf/sig, NEXT_i, root signatures, precompute | ≈4.56 K compressions/sig | maintenance pool, capped at `maintenance_threads` |
| foreground | `sign`, `verify` | 1 to 4 compressions + memcpy ((c1)); ≈2.1 K ((b)) | the caller's thread |

Rules:

1. **One level of parallelism.** The XMSS layer splits work into tasks of one leaf group
   (16 leaves = 1072 chains, 0.8 ms on Zen4 placeholders). Inside a task it calls the hash
   layer with single-threaded planners (`Planner::global()` is single-threaded). Never use
   `Planner::threads(n > 1)` from inside an XMSS task. If the application enables the hash
   layer's `rayon` feature, `Executor::Rayon` uses the same rayon pool, so nesting is still
   safe.
2. **One executor per process, shared by all keys.** `Executor` is a cheap handle with these
   variants: `Rayon(Arc<rayon::ThreadPool>)`, the application's own pool; `Dedicated { threads }`,
   created lazily with `available_parallelism()` workers; and `Inline` for tests and
   single-threaded deployments. Many `Signer`s share one maintenance queue, ordered by deadline
   (`signatures left in the current tree / observed signing rate`), so one busy key does not
   starve another.
3. **Background capacity sets the sustained signing rate.** Each signature costs one leaf
   (4550 compressions) in the background no matter how fast the foreground is. Sustained rate
   ≈ `maintenance_threads × f / (4563 · c16)`: about 19.7 K sig/s per core on Zen4 placeholders
   (39 K on Zen5), so 4 threads sustain ≈ 79 K sig/s per process. Bursts above that are absorbed
   by the trees already built. `ready_trees_ahead = P` absorbs P·2^h' signatures (64 KiB of nodes
   per tree for (b); each extra tree with chain cache is +33.5 MiB). If the backlog would make a
   signer wait, the default "help" policy makes the signer build the missing leaf group itself
   rather than sleep.
4. **Foreground never hops threads.** A thread handoff costs microseconds, which is more than a
   whole (c1) signature. Under (b)/(cs) the caller runs the ragged x16 chain batch itself.
   `sign_batch` and `verify_batch` widen the batch on the caller's thread and use the executor
   only above ≈ 64 signatures.
5. **Cache-friendly tasks.** A leaf-group task's working set (1072 × 32 B chain state plus
   L-tree scratch, under 100 KiB) fits in the 1 MiB L2 of Zen4/Zen5. Chain-cache output
   (536 KiB per group for s = 1) is written with streaming stores. On multi-CCD parts no
   affinity is needed, because tasks share no hot data. With SMT enabled, size pools by
   physical cores: two x16 AVX-512 streams on one core gain little.
6. **Priorities in the maintenance queue** (design-traversal.md §3.7): the NEXT_0 group needed
   soonest, then chain-cache refill (window variant only), then NEXT_i (i ≥ 1) groups, then root
   signatures of completed NEXT_i (persisted once, §5.6), then r/H_msg precompute.

## 8. Test strategy

The teammate's [TEST_VECTORS.md](TEST_VECTORS.md) §6 gives a bottom-up order and §4 the vector
files. The plan below builds on it. Vectors come from xmss-reference 171ccbd and are
cross-checked against liboqs, Botan, openHiTLS and bc-test-data. Every layer is tested before
the next is built.

1. **Parameters and encodings.** OIDs and sizes against RFC 8391 Table 5. `toByte`, ADRS words
   and bytes (`primitives.json`), and index encodings of 3, 5 and 8 bytes.
2. **Hash functions at word level.** PRF, PRF_keygen, F, H and H_msg against `primitives.json`,
   and against a byte-oriented implementation built on the `sha2` dev-dependency (independent of
   our kernels). Check midstate equivalence (MS·block = full hash). Check H_msg at the padding
   boundaries (message lengths 55/56, 63/64, 119/120).
3. **Batch equals scalar.** Property tests over random batches: every width 1..=N, shared and
   per-job CV and blocks, 1..=4 blocks, every kernel forced via `Planner::only`. The fused SoA
   kernels (`kernels.rs`) get the same against scalar chains, with ragged per-lane start and
   length and lane refill.
4. **WOTS.** base_w (the RFC example, and the checksum extremes of all-0 and all-ff messages),
   all 67 sk values first (this catches the wrong SK derivation), then pk, sign and pkFromSig
   against `wots.json`. Property: pkFromSig(sign(m)) = pk.
5. **L-tree, leaf, subtree, auth path.** Against `wots.json` (row lengths 67→34→…→1, odd node
   carried) and `subtree_h10.json` (all 2047 nodes, auth paths, roots of other layers, tree
   indices above 2^32).
6. **Keygen.** `keygen.json` for all sets. Use `liboqs_kats_crosschecked.json` for random-seed
   keys (KAT DRBG order: SK_SEED ‖ SK_PRF, then PUB_SEED). Sanity check: the 20/2 root equals the
   60/6 layer-1 tree-0 root.
7. **Signing.** Compare `hazmat::sign_at` with the 174 signatures in `sig_<set>.json`. On a
   mismatch, diff the per-layer trace (R, digest, leaf, root) to locate the faulty stage. Then
   do the same through the real `Signer`: `open_with_floor(idx)` on a test log and sign. That
   must give identical bytes. Index 2^h − 1 must sign and verify (the reference signer cannot do
   this; TEST_VECTORS.md §3).
8. **Verification.** All positive vectors, `negative.json`, and systematic mutation: flip bits
   in idx, r, every layer's WOTS signature and auth path, and the message. Wrong OID or length
   and idx ≥ 2^h must give `Malformed` or `Invalid`, never a panic. Reverse interop: the
   teammate's `xmss-ref-harness verify` accepts our signatures (CI job).
9. **Traversal differential tests.** These are the main tool for the stateful code. Since every
   signature is a deterministic function of (seeds, idx), every traversal must be byte-identical
   to `sign_at`.
   - Test-only small parameter sets (feature `test-params`: h' ∈ {2, 3, 4}, d ∈ {2, 3, 4}) with
     real SHA-256 sweep **every** index of a key, across every rollover of every layer, for each
     stride s, with random restarts (`open_with_floor` at random indices must continue
     byte-identically).
   - For 60/6 and 40/4: windows of a few thousand signatures around 2^(10k) boundaries,
     including the last index.
   - Make the traversal code generic over a node algebra (`trait NodeOps`) so the same code runs
     with **symbolic nodes** (as in the appendix simulator), checking that every H receives the
     correct siblings. That is cheap enough to sweep millions of indices of the real parameter
     shapes, which is how the reference BDS issue was found. Mandatory if BDS is ever
     implemented.
   - Count leaves built per index and assert the schedule's invariant (exactly one NEXT_0 leaf
     per signature on average; no leaf built twice except in a declared rebuild).
10. **State and WAL.** Model-based tests with a scripted `IndexLog` that can fail, return
    `Conflict`, delay, or "crash" (inject a panic or abort at every step: before `advance`,
    after `advance` but before return, mid-signature, during pre-reservation). Invariant over
    arbitrary crash/restart sequences: no index is released twice, and every released index is
    below a durable mark. Exercise the reservation state machine with `loom`. For
    `FileIndexLog`: torn-write simulation (corrupt one slot, then recovery picks the other),
    refusal of a lower seq or value, a second open failing on flock, and directory fsync on
    creation (verified with an fs-fault layer or `strace` in CI). Exhaustion with test params:
    exactly 2^h signatures, then `Exhausted`, with reservations clamped at 2^h. Fork: a child
    process must get `Poisoned`.
11. **Concurrency stress.** N threads × M signatures on one `Signer` and on many `Signer`s that
    share an executor. Collect indices (unique, no gaps beyond declared burns) and verify every
    signature. Run with the maintenance pool deliberately starved, to exercise the "help" path.
12. **Fault and artifact store.** A corrupted stored root signature must make `open` fail with
    `Fault`. A missing artifact must be recomputed twice and compared. Turn on
    `verify_before_release` in CI.
13. **Fuzzing** (cargo-fuzz). `verify` on arbitrary (pk, msg, sig) never panics. Parsers for
    `PublicKey`, `SecretKey` and `Signature`, and `FileIndexLog` slot parsing, are fuzzed too.
    Differential fuzzing of batch vs scalar hashing.
14. **Cost instrumentation.** A feature `count-compressions` counts compressions per operation.
    Tests assert the model: leaf = 4550, tree = T(h'), WOTS sign = 134 + 4Σd, verify formula,
    (c1) foreground ≤ 4. This catches silent regressions such as lost midstates (a leaf would cost
    6825).
15. **Secret hygiene.** `Debug` never prints secrets. Drop wipes (checked through a test hook
    on the slab). Core dumps exclude the slab (`MADV_DONTDUMP`; manual check).
16. **Benchmarks** (criterion). keygen, `open`, sign latency and throughput, verify and
    verify_batch per parameter set. Compare against the design-params.md formulas and feed the
    measured c16, c_ni and η back into §6.

## 9. Open questions for the user

1. **Parameter set and SLOs.** 60/6 (or 40/4)? What sustained and peak signing rate, what
   latency target (p99), and what message sizes? Do messages arrive pre-hashed (≤ 55 bytes keeps
   H_msg at 3 compressions)? Is 14.8 KB per signature acceptable, or is size more important than
   keygen and restart time (which would mean 60/3 with variant (b'))?
2. **Strict SP 800-208?** Is §6.2 required (a fresh random S_XMSS and SK_PRF per XMSS tree,
   persisted)? It breaks deterministic rebuild and KAT reproducibility, and a software library
   cannot be SP 800-208-validated anyway (§8.1 requires a FIPS 140 Level 3+ hardware module).
   Recommendation: no, but keep the seam.
3. **Is BDS a hard requirement?** That is, is there a memory-constrained deployment (tens of KiB
   per key), or was "BDS" shorthand for "fast signing"? Recommendation: (c) now, BDS (HRB13
   schedule) later only if needed.
4. **Which WAL?** The application's own WAL (we provide the adapter), a replicated log, a
   database row, or our `FileIndexLog`? What fsync latency should we expect, how many indices
   may be lost per crash (sets `chunk`), and must `advance` be synchronous with the
   application's commit?
5. **HA and multi-host.** Is failover needed? One key cannot be shared safely across hosts. The
   options are separate keys per host, SP 800-208 §7 distributed multi-tree, or RFC 10033
   sectorization. Is fencing by `advance`'s CAS enough for the planned failover mechanism?
6. **Memory budget.** How much memory per key, and how many keys per process? (c1) is 34 MiB per
   key for 60/6; (c4) is 9 MiB at about 6 µs latency; (b) is 0.7 MiB at about 27 µs.
7. **Secret-key format.** Is our own versioned seed format acceptable? Do you need to import or
   export the xmss-reference/liboqs format? Recommendation: no live import (state-duplication
   hazard), only a hazmat seed extractor for tests.
8. **r derivation.** Keep RFC r = PRF(SK_PRF, idx), which is reproducible against KATs, or allow
   BHRV21 r-grinding for faster verification? Recommendation: RFC, grinding off.
9. **Exhaustion policy.** Which warning thresholds? Should all 2^h indices be usable (the RFC
   allows it; xmss-reference and liboqs lose the last one), and what should happen at the end:
   wipe in memory only, or also delete the key file?
10. **Index ordering.** Is it acceptable that signatures from concurrent threads are released
    out of index order? If consumers need monotone indices, signing must be serialized.
11. **Fault hardening defaults.** Persist upper-layer root signatures (artifact store, on by
    default)? Turn on `verify_before_release` for layer 0 (+2.5 K compressions per signature,
    about +55% hashing)?
12. **Restart budget.** For h' ≤ 10, restart is ≤ 40 ms on 16 cores, so no cache file is
    needed. Do we need a persisted (MAC'd) tree cache for h' = 20 sets, or will those sets not be
    used?
13. **Dependency policy.** Is `rayon` acceptable as a non-dev dependency, along with `zeroize`,
    `arc-swap` and `libc` (for flock, madvise, fdatasync)? Is `unsafe` acceptable outside
    `sha256/`?
14. **Upstream report.** My simulation says xmss-reference's and liboqs's XMSS^MT BDS schedule
    produces invalid signatures for 40/8 and 60/12 after 2^20 signatures. The cause is
    `xmss_core_fast.c`: the NEXT_i guard compares `next_leaf` with `1 << full_height` instead of
    `1 << tree_height`. I could not run the C code to confirm (the build was denied in my
    session). The vectors teammate's `tools/ref-harness` `fastcore-seq` can confirm it: sign
    2^20 + 1 consecutive 40/8 signatures with the BDS core and verify the last one (about 15 G
    compressions, roughly 10 to 30 minutes on one core). Report upstream if confirmed?
15. **Hash-layer interface** (coordination with the SHA-256 teammate). Does `sha256` export
    the 16-lane SoA compression with per-lane masks for fused, lane-refilled chain kernels? Is
    there a "secret CV" flag so planner scratch is wiped after batches whose CV is `MS_kg` or
    `MS_prf`? Multi-stream SHA-NI (x2 to x4) and `Hybrid18` lower the width below which the
    planner should leave x16, so the verify and sign latency estimates should be refreshed when
    BATCH_HASH.md lands.

## References and background reading

- **RFC 8391**, XMSS: eXtended Merkle Signature Scheme (2018), and its errata. Verified: 5572,
  5573, 6024, 6821, 7412, 8382, 8383, 8396, 7900. Held for document update: 6352, 8424, 8534.
  Rejected: 7420. Details in design-spec.md.
- **NIST SP 800-208**, Recommendation for Stateful Hash-Based Signature Schemes (2020): §5.1/§6.2
  PRF_keygen and per-tree seeds, §7 distributed multi-tree, §8.1 state update before export,
  footnote 9 (sign each root once), §9.1 non-volatile storage.
- **RFC 10033**, Hash-Based Signatures: State and Backup Management (2026).
- [BDS08] J. Buchmann, E. Dahmen, M. Schneider, "Merkle Tree Traversal Revisited", PQCrypto 2008.
- [HRB13] A. Hülsing, L. Rausch, J. Buchmann, "Optimal Parameters for XMSS^MT", CD-ARES 2013.
- [HBB13] A. Hülsing, C. Busold, J. Buchmann, "Forward Secure Signatures on Smart Cards", SAC 2012.
- [MKF+16] D. McGrew, P. Kampanakis, S. Fluhrer, S.-L. Gazdag, D. Butin, J. Buchmann, "State
  Management for Hash-Based Signatures", SSR 2016.
- [BHRV21] J. W. Bos, A. Hülsing, J. Renes, C. van Vredendaal, "Rapidly Verifiable XMSS
  Signatures", TCHES 2021(1).
- [CMP18] L. Castelnovi, A. Martinelli, T. Prest, "Grafting Trees: a Fault Attack against the
  SPHINCS framework", PQCrypto 2018.
- [GKPM18] A. Genêt, M. J. Kannwischer, H. Pelletier, A. McLauchlan, "Practical Fault Injection
  Attacks on SPHINCS", ePrint 2018/674.
- [KMN14] M. Knecht, W. Meier, C. U. Nicola, "A space- and time-efficient Implementation of the
  Merkle Tree Traversal Algorithm", arXiv:1409.4081, 2014.
- **xmss-reference** (github.com/XMSS/xmss-reference), master 171ccbd (2021-03-16); key
  derivation change in 3e28db2 (2020-04-28, merged 2020-05-11).
- **liboqs** `src/sig_stfl/xmss` (vendored xmss-reference) and `tests/KATs/sig_stfl/xmss`.
- **Cisco hash-sigs** (LMS/HSS): reservation (`hss_reserve_signature`, autoreserve), short
  private key with the working key regenerated on load.
