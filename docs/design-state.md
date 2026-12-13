# Design, part 3: state persistence and the WAL hook

This is part of the XMSS^MT design; [DESIGN.md](DESIGN.md) is the index. This file covers
section 5.

## 5. State persistence and the WAL hook

### 5.1 Requirements we must meet

- **SP 800-208 §8.1:** "when the cryptographic module accepts a request to sign a message, the
  cryptographic module shall increment the leaf index … and shall store the incremented leaf
  index value in nonvolatile storage before exporting a signature value or accepting another
  request to sign a message. The cryptographic module shall not use an OTS key to generate a
  digital signature more than one time."
- **SP 800-208 §9.1:** writing to a file is not enough, because OS caching defers the real write.
  The update must reach non-volatile memory before the signature leaves. Monotonic hardware
  counters are recommended where available.
- **SP 800-208 §8.1, footnote 9:** "Implementations compliant with this publication must sign the
  root of each tree only once." Re-signing the same root is harmless in theory but enables fault
  attacks ([CMP18], [GKPM18]). See §5.6.
- **SP 800-208 §8.1** also requires a hardware module (FIPS 140 L3+), no private-key export, and
  an approved RBG. As a software library we cannot be validated, but we follow the algorithmic
  rules.
- **RFC 8391 §4.1.9:** "An implementation MUST NOT output the signature before the private key is
  updated."
- **RFC 10033** (Hash-Based Signatures: State and Backup Management, Sept 2026) §4: treat
  "sign + state update" as an ACID transaction. It also calls out cloning (fork, VM snapshot or
  clone, backup restore) as the main practical risk and recommends configurable "nearing
  exhaustion" warning thresholds (§3.4). [MKF+16] introduced the reservation approach we use.

### 5.2 What has to be persisted

Signer state is `(static secret, index)`. Everything else is derived:

| item | nature | persisted? |
|---|---|---|
| SK_SEED, SK_PRF, SEED, root, OID | static secret | yes: the key file, written once at keygen |
| next unused index | mutable | **yes: through the `IndexLog` hook, before release** |
| tree node caches, NEXT-tree progress | deterministic f(seeds, idx), public | no; optional MAC'd cache file to speed restart |
| upper-layer root WOTS signatures | deterministic, public | **recommended** (§5.6), MAC'd |
| WOTS chain cache (c) | deterministic, **secret** | never |
| r / H_msg prefixes for reserved indices | deterministic, secret-ish | never |

So the **only** thing that must be durably updated per signature is the index, and only as a
high-water mark (§5.3). Restart rebuilds the caches from (seeds, idx). With full rebuild (no
cache file), d current trees are needed before the first signature and the partially built NEXT
trees can follow in the background:

| set | tree T(h') | first signature (d·T) | full rebuild avg / worst ((d + (d−1)/2)·T / (2d−1)·T) | 16 cores Zen4 ph.: first sig | full avg / worst | Zen5 ph. full avg / worst |
|---|---|---|---|---|---|---|
| 20/2 | 4.7 M | 9.3 M | 11.7 M / 14.0 M | 7.2 ms | 9.0 / 10.8 ms | 4.5 / 5.4 ms |
| 20/4 | 146 K | 583 K | 0.80 M / 1.0 M | 0.45 ms | 0.62 / 0.79 ms | 0.31 / 0.39 ms |
| 40/2 | 4.8 G | 9.6 G | 11.9 G / 14.3 G | 7.4 s | 9.2 / 11.1 s | 4.6 / 5.5 s |
| 40/4 | 4.7 M | 18.7 M | 25.7 M / 32.7 M | 14.4 ms | 19.8 / 25.2 ms | 9.9 / 12.6 ms |
| 40/8 | 146 K | 1.2 M | 1.7 M / 2.2 M | 0.90 ms | 1.3 / 1.7 ms | 0.65 / 0.84 ms |
| 60/3 | 4.8 G | 14.3 G | 19.1 G / 23.9 G | 11.1 s | 14.7 / 18.4 s | 7.4 / 9.2 s |
| **60/6** | 4.7 M | 28.0 M | 39.7 M / 51.3 M | **21.6 ms** | **30.6 / 39.6 ms** | 15.3 / 19.8 ms |
| 60/12 | 146 K | 1.7 M | 2.6 M / 3.4 M | 1.3 ms | 2.0 / 2.6 ms | 0.98 / 1.3 ms |

Time = C · c16 / (16 · f · η), with c16 = 50 (Zen4) or 25 (Zen5) cycles/compression,
f = 4.5 GHz and η = 0.9. Single core is 16/η ≈ 17.8x longer. For h' ≤ 10 the rebuild is cheap
enough that **no cache file is needed**. For h' = 20 a MAC'd cache file of tree nodes (public;
64 MiB/tree, or 64 KiB/tree in the (b') layout) cuts restart to roughly one bottom-subtree
rebuild.

### 5.3 The hook: conditional, durable high-water-mark appends

```rust
/// Identifies a key: SHA-256("xmss-mt key id v1" || pk_bytes).
pub struct KeyId(pub [u8; 32]);

/// A durable record that every index < `reserved_until` may have been used.
pub struct Reservation {
    pub key_id: KeyId,
    pub prev: u64,           // value this record supersedes (fencing / CAS)
    pub reserved_until: u64, // strictly increasing, ≤ 2^h
    pub seq: u64,            // monotone record counter
}

pub enum LogError { Conflict { current: u64 }, Io(std::io::Error), Other(Box<dyn Error + Send + Sync>) }

/// The WAL hook. Implemented by the application (its own WAL, a DB row, a replicated log,
/// a TPM NV counter, ...) or by the provided `FileIndexLog`.
pub trait IndexLog: Send + Sync + 'static {
    /// Highest durable `reserved_until` for this key, or None if the log has never seen it.
    fn recover(&self, key: &KeyId) -> Result<Option<u64>, LogError>;

    /// Durably advance the high-water mark from `r.prev` to `r.reserved_until`.
    /// MUST NOT return Ok before the record survives power loss (fdatasync, quorum commit, ...).
    /// MUST fail with `Conflict` if the stored value is not `r.prev` (another writer exists).
    /// Never called concurrently for the same key by one Signer.
    fn advance(&self, r: &Reservation) -> Result<(), LogError>;
}

pub struct ReservePolicy {
    pub chunk: u64,     // indices reserved per advance(); default 4096 (choose per §5.4)
    pub low_water: u64, // pre-reserve in the background when fewer than this remain; default chunk/2
    pub warn_remaining: Option<u64>, // RFC 10033 §3.4 "nearing exhaustion" threshold
}
```

Why conditional (`prev` must match): with a replicated or shared WAL and failover, a stale
signer that is still alive could otherwise advance its window after a new owner recovered the old
high-water mark, which would hand out overlapping indices. The CAS turns that into a
`Conflict`. The signer then **poisons itself** and refuses all further signing. Stores without
conditional writes (a plain local file under an exclusive lock) implement the check under their
lock.

Signer algorithm (in-process; `limit` = durable high-water mark, `next` = next index to hand out):

```
sign(msg):
  i = next.fetch_add(1)                       // lock-free fast path
  if i >= limit:                              // slow path, rare
      lock(reserve_mutex)
      while i >= limit:                       // group commit: one advance() serves all waiters
          if limit == 2^h: return Err(Exhausted)
          new = min(limit + chunk, 2^h)
          log.advance(Reservation{prev: limit, reserved_until: new, ..})?   // Err => poison
          limit = new                          // publish (Release); wake waiters
  if (limit - next) < low_water: nudge background pre-reservation (same advance(), off the critical path)
  build signature for index i from read-only caches (waits only if tree(i) not yet built)
  return signature                             // index i is durable-consumed: i < limit
```

- **Guarantee:** a signature for index i is only released if a record with
  `reserved_until > i` is durable. A crash at any point never leads to reuse, as long as the
  store honours its contract and is never rolled back (§5.5).
- **What is lost on crash:** every index in `[next, durable_limit)`: at most `chunk + low_water`
  indices (one in-flight pre-reservation), plus any signatures computed but not yet returned.
  Their indices are consumed and never reissued. The in-memory caches are lost and rebuilt
  (§5.2).
- If `advance` fails with an I/O error, the signer keeps signing inside the already durable window
  and retries. If the window is exhausted it returns `Err(LogUnavailable)`. It **never** retries
  with a lower value and never signs beyond `limit`.
- `Signer::open(sk, log)`: `recover()` returns `Some(H)`, so start at `next = limit = H`. It
  returns `None` only for a brand-new key: keygen writes the initial record (0 or `chunk`) through
  the log before returning the key. For an existing key file `None` is a hard error
  (`UnknownKeyState`): an empty or wrong log must not silently restart at 0. An explicit
  operator override, `open_with_floor(H)`, exists for disaster recovery.

**Choosing `chunk`.** One fsync costs ~20 to 100 µs on NVMe with power-loss protection and 1 to
10 ms on consumer SSDs or networked logs. At the (c1) throughput ceiling (≈280 K sig/s on 16 Zen4
cores, placeholder), chunk = 4096 means ~70 advances/s, and with `low_water` they never block
signers. Loss per crash is ≤ 6144 indices: irrelevant for 2^40 or 2^60 keys. For h = 20 keys,
pick chunk ≤ 64 (or 1 with a fast log), because 2^20 signatures last only **≈3.7 s** at full
speed. At full speed a 40-bit key lasts ≈45 days and a 60-bit key ≈1.3·10^5 years.

**Provided implementation `FileIndexLog`** (in-crate, so most users need no code):

- One file per key, opened `O_RDWR`, `flock(LOCK_EX | LOCK_NB)` for the lifetime of the Signer
  (a second process fails fast).
- Two fixed 64-byte slots A/B (alternating by `seq`). Each slot holds magic, version, key_id,
  seq, reserved_until and a checksum (SHA-256 truncated, or CRC32C). An advance writes the other
  slot with `pwrite` + `fdatasync`. Recovery takes the valid slot with the highest seq and
  requires `reserved_until` to be monotone; a torn write can only damage one slot.
- Creation: write both slots, `fsync` the file **and the directory**.

Adapters (docs or examples, not core): "append to the application's WAL and wait for its group
commit" (the `advance` call blocks the calling thread until commit; async apps call `sign` from a
blocking pool or rely on background pre-reservation so the foreground almost never waits), and
"TPM 2.0 NV counter" (hardware monotonic, rollback-resistant).

### 5.4 Concurrency: many signing threads, one key

- `Signer` is `Send + Sync`; `sign(&self, …)`. Index allocation is an `AtomicU64::fetch_add`
  inside the durable window. The slow path uses one mutex + condvar (group commit), and
  background pre-reservation keeps the slow path off the critical path.
- Signatures for different indices are built **concurrently** from read-only snapshots: per layer
  an `Arc` to the immutable current tree, plus the current root signatures. The bottom-layer chain
  cache (c) is indexed by leaf slot, and each slot is read by exactly one signer (its index) and
  then wiped. Rollover publishes the new tree snapshot with an atomic swap; a signer whose index
  falls into a not-yet-ready tree blocks on that tree's readiness latch (or helps build it).
- Release order is not index order across threads. That is fine for security; document it for
  consumers that assume monotone indices.
- `sign_batch(k)` takes k consecutive indices with one `fetch_add(k)`.
- One key, one process: enforced for `FileIndexLog` by `flock`. For application logs, the CAS in
  `advance` provides fencing. Multiple hosts sharing one key are out of scope. Use separate keys,
  SP 800-208 §7 distributed multi-tree, or RFC 10033 §5.3 "sectorization" if HA is required
  (open question).

### 5.5 Hazards we document but cannot fully prevent in software

- **Rollback:** restoring the index log from backup, VM snapshot or revert, or copying key+log to
  a second machine. Mitigations: keep the log outside snapshot/restore scope; hardware monotonic
  counter backend; `key_id` in every record; refuse unknown-state keys (above); optionally publish
  used indices (RFC 10033 §4: verifiers can detect reuse if they see all signatures).
- **`fork()`** of a process holding a Signer: the child would share the in-memory window. Use
  `pthread_atfork` / `MADV_WIPEONFORK` on the secret slab and a pid check in `sign()` that poisons
  the signer in a child.
- **Exhaustion:** reservations are clamped at 2^h. `remaining()` and the `warn_remaining`
  callback/metric come first. At 2^h, `sign` returns `Exhausted`, in-memory secrets are wiped,
  and destroying the key file is left to the operator.

### 5.6 "Sign each root once" and fault hardening

Upper-layer WOTS signatures are deterministic, so recomputing them after a restart gives the same
bytes. But a fault during the recomputation of a *root* would make the parent OTS key sign two
different messages: a forgery primitive ([CMP18] grafting-tree attack on SPHINCS, which applies
equally to XMSS^MT). Therefore:

1. When NEXT_i completes, compute its root signature once and persist (root, signature) via a
   small **artifact store**: a MAC'd file next to the key, ≤ (d−1)·2.2 KB, rewritten at most once
   per 2^h' signatures. The MAC key is derived from SK_SEED with a distinct domain-separation label.
2. On restart, load the stored signatures and **compare** them against the rebuilt roots (run
   pkFromSig → L-tree → compare with the rebuilt upper-tree leaf: ~2.5 K compressions per layer).
   On mismatch, stop (fault or corruption); never re-sign.
3. If the artifact is missing (lost file), recompute twice and compare before use.
4. Optional `verify_before_release` for the layer-0 part: about +2.5 K compressions per
   signature. Off by default on servers.

### 5.7 Zeroization and secret hygiene

Secret: SK_SEED, SK_PRF, **the midstates `MS_kg` and `MS_prf`** (each is equivalent to its seed),
WOTS secret-key elements, chain values below the published position (the whole chain cache for
unused leaves), and precomputed r values. Public: SEED, `MS_pub`, all tree nodes, roots and
signatures.

- `zeroize` on all secret buffers. `Zeroizing<[u32; 8]>` for seeds and midstates, and secret
  slabs wiped on drop.
- Large secret slabs: anonymous `mmap` + `MADV_DONTDUMP` + optional `mlock`, `MADV_WIPEONFORK`.
  Wipe each chain-cache slot after use.
- Kernel scratch: the hash layer's planner buffers that receive secret blocks (PRF_keygen inputs
  contain the SK_SEED midstate as CV) must be wiped or reused in place. Register and stack
  residue in SIMD kernels is best effort (`vzeroall` at kernel exit is cheap). Document that Rust
  cannot guarantee stack scrubbing.
- Constant time: XMSS signing touches secrets only through SHA-256 compressions with
  data-independent control flow. Chain lengths depend on M' (public) and cache lookups are
  indexed by public digits. No secret-dependent branches or indices should exist; review the
  fused kernels for that.
