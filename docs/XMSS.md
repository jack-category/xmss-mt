# XMSS^MT implementation guide

This covers the implementation as built: the API, the signer architecture, index safety, measured
performance, monad-bft integration notes and open items. The design record is in `DESIGN.md`
and `design-*.md`, the batch hash layer in `BATCH_HASH.md`, and the test vectors in
`TEST_VECTORS.md`.

## API

```rust
use xmss_mt::{FileIndexLog, Params, SecretKey, Signer, SignerConfig, Verifier, verify};

// Key generation (SP 800-208 WOTS+ derivation; seeds from the OS RNG).
let sk = SecretKey::generate(Params::XMSSMT_SHA2_60_6_256)?;
let pk = sk.public_key();                 // pk.to_bytes(): OID || root || PUB_SEED (68 bytes)
let sk_bytes = sk.to_bytes();             // our own format: seeds + root, no index

// First use of a key: create its log file (fails if it exists) and index record.
let signer = Signer::create(&sk, FileIndexLog::create("/var/lib/node/xmss.idx")?, SignerConfig::default())?;
// Every later start: resume at the durable high-water mark (the file must exist).
let signer = Signer::open(&sk, FileIndexLog::open("/var/lib/node/xmss.idx")?, SignerConfig::default())?;
let _maintenance = signer.spawn_maintenance();     // background thread; stops when dropped

let sig = signer.sign(b"consensus message")?;      // 14,824 bytes for 60/6
verify(&pk, b"consensus message", &sig)?;          // plain RFC 8391 verification

// Verifier side: one Verifier per validator key.
let v = Verifier::new(pk);
v.verify(b"consensus message", &sig)?;
// Many signatures (any mix of keys) at once; same results as Verifier::verify.
let results = xmss_mt::verify_batch(&[(&v, &b"consensus message"[..], &sig[..])]);
```

`Signer` is `Send + Sync`; share one instance per key (`Arc<Signer>`). There must be exactly one
signer per key: `FileIndexLog` enforces this per file with `flock` and checks before every write
that the file was not replaced; the compare-and-set in `IndexLog::advance` catches a second
writer. A forked child's copy of a signer refuses to sign (`Poisoned`).

Supported parameter sets are the SP 800-208 SHA-256 n = 32 sets: XMSS-SHA2_{10,16,20}_256 and
XMSSMT-SHA2_{20/2, 20/4, 40/2, 40/4, 40/8, 60/3, 60/6, 60/12}_256. `Params::custom(h, d)` makes
non-standard sets (OID 0) for tests.

## Signer architecture

For every layer the signer holds:

- all nodes of the **current subtree**, so auth paths are lookups;
- the **next subtree**, built in the background in 16-leaf chunks (1072 chains, exactly 67
  sixteen-lane batches). Chunks are computed without the lock and committed under it;
- for layers ≥ 1, the WOTS+ signature of the current root below. It is computed once, when the
  lower next tree completes, so it is ready before the rollover.

The serialized bytes of signature layers 1..d are rebuilt once per bottom-tree rollover. Signing
copies them with a memcpy.

**Bottom-layer chain cache.** While a bottom-layer leaf is computed (as part of the next tree),
the signer keeps the WOTS+ chain values at positions 0, s, 2s, … Signing then advances each chain
by at most s − 1 steps. A leaf's entry is moved out when its index is signed and wiped by the
maintenance thread. At most 2^h' + `lookahead` leaves are cached.

**Signing path.** `sign` locks briefly: it takes the next index, makes sure the current trees cover
it (rolling over, or finishing the tree synchronously if maintenance fell behind), and picks up an
`Arc` to the bottom tree, the chain-cache entry and the upper bytes. It then computes, without the
lock: r = PRF(SK_PRF, idx), H_msg, the remaining chain steps, the layer-0 bytes, and the memcpy.

**Background work.** Each signature leaves about one leaf of work for later (~4.6 K
compressions). `spawn_maintenance` starts a thread for it, and it can be called more than once for
more threads (jobs are distinct chunks). Alternatively, call `maintain()` from your own scheduler.
Maintenance also wipes consumed cache entries and extends the index reservation before it runs out.
Budget one maintenance thread per ~10 K signatures/s (see the load test below); consensus rates
need one. If maintenance falls behind, the signature that needs an unfinished tree finishes it
itself, on up to 8 scoped threads (not rayon: this happens under the signer's lock, and a rayon
worker could steal a task that blocks on that same lock).

**Restart.** Nothing but the index high-water mark is persisted. `Signer::open` rebuilds the
current subtree of every layer (the d trees) and the upper-layer root signatures; the next trees
fill in through maintenance. For 60/6 this takes ~35 ms on 8 threads.

## Index safety (the WAL hook)

```rust
pub trait IndexLog: Send + Sync {
    fn load(&self, key: &KeyId) -> Result<Option<u64>, LogError>;
    /// Durable before returning; Conflict if the stored value != prev.
    fn advance(&self, key: &KeyId, prev: Option<u64>, new: u64) -> Result<(), LogError>;
}
```

- **Durable before release.** Indices are handed out in order, and only below the durable
  high-water mark. A crash loses at most the unused rest of the reservation; those indices are
  never reissued.
- **Reservations.** Indices are reserved `reserve_chunk` at a time (default 4096). Maintenance
  extends the reservation when fewer than `reserve_low_water` (default 2048) remain, so the
  signing thread normally never waits for fsync. When the reservation is used up, `sign` either
  blocks on the log (`block_on_reservation = true`, the default) or returns
  `ReservationUnavailable`. With `reserve_low_water = 0`, maintenance skips early reservations
  but still refills an empty reservation in nonblocking mode.
  A crash loses at most `reserve_chunk + reserve_low_water` indices.
  `reserve_chunk` is clamped to 2^h / 256 (at least 1) and `reserve_low_water` to `reserve_chunk`,
  so a small key survives at least 128 restarts. The 60-height sets are not affected.
- **Log failures.** A failed background extension is retried with exponential backoff (10 ms
  doubling to 1 s), so a broken disk does not make the maintenance thread spin. `sign` sees the
  error only once the reservation is used up.
- **Fatal errors.** `Conflict` (another writer, or a rolled-back log), `WrongKey` and `Replaced`
  poison the signer permanently: every later `sign` returns `Poisoned`. So does use after `fork()`
  in the child, and a panic while the signer's state lock was held.
- **Consistency checks.** Chain-cache entries record the OTS key (layer, tree, leaf) they belong
  to. Under the lock, before any secret is used, `sign` checks that the entry it picked up
  belongs to the index's OTS key, and that a rollover moves each layer to the next subtree
  and to the tree that was being built for it. These hold by construction: indices are taken
  one at a time under the state lock. A failure would mean a bug that signs with another
  key's secrets, so the signature is not produced, `sign` returns `Internal` and the signer is
  poisoned.
- **Unknown keys.** `Signer::open` fails with `UnknownKeyState` if the log has no record, so a
  restored or copied key cannot silently restart at index 0. `Signer::open_with_floor` is the
  explicit disaster-recovery override.
- **Damaged keys.** The key id comes from the public half, so a damaged `SK_SEED` still finds the
  key's log record. Every `Signer` constructor checks that the rebuilt top tree has the stored
  root before it writes the log, and otherwise fails with `KeyMismatch`, so a bad key cannot burn
  indices on invalid signatures. The check is free: the rebuild computes that tree anyway.
  `SecretKey::from_bytes` does not check (it would cost a full top-tree build).
- **Implementations:**
  - `FileIndexLog` is durable: one file per key with two checksummed 64-byte slots, at offsets 0
    and 4096 so that they never share a sector or page. Each write goes to the slot *not* holding
    the newest valid record, with `pwrite` and `fdatasync`. The file and its directory are fsynced
    on creation, and `flock` is held for the handle's lifetime. A torn write can only damage the
    slot being written, and a failed write is retried into the same slot.
  - `FileIndexLog::open` fsyncs the file and its directory before reading. A writer that died
    between `pwrite` and `fdatasync` leaves a newer record in the page cache that is not on disk.
    Without the sync, the next writer would resume from it and overwrite the other slot, which
    holds the only durable record. A power loss during that write would then recover an older
    mark than indices already used.
  - Storage assumptions: `fdatasync` returning `Ok` means the written slot survives power loss; a
    write interrupted by power loss can damage only the 4 KiB page being written (the checksum
    rejects it); and a failed writeback is either reported by a later fsync or leaves the pages
    dirty. Linux has not always met the last assumption: after an `EIO` it can mark pages clean
    and report the error only once, to the fd that saw it. A process that died after such an
    error leaves a record that `open` cannot tell from a durable one. Keep the log on storage
    that reports errors reliably (no thin provisioning that can run out of space; no NFS
    without hard mounts), and do not restart a signer on a disk that has logged I/O errors.
  - `flock` locks the inode, not the path. So before every write `FileIndexLog` checks that the
    path still names its inode (else `Replaced`), and that the file still holds the record it
    last wrote (else `Conflict`). This catches a log replaced by rename, unlinked, or overwritten in
    place with an old backup. It is a check at each log write, not a lock: a second signer
    started on a replaced file can still use indices until the first signer's next write.
  - `FileIndexLog::create` makes a new file and fails if one exists. `FileIndexLog::open` requires
    an existing file, so a wrong path or an unmounted volume is an error, not an empty log.
  - `MemoryIndexLog` is for tests only.
  - `FnIndexLog` wraps two closures for an application-provided store.

### monad-bft integration notes

From a read-only survey of `../monad-bft`; nothing there was modified.

- **monad-bft has no durable WAL to reuse.** `monad-wal` is a debug trace: the node opens it with
  `sync = false`, drops entries when it lags, deletes old chunks at startup, and never replays it.
  Consensus safety state (`highest_vote` etc.) is also never fsynced, and router sends run before
  ledger/config writes. **Use `FileIndexLog`** on a local disk outside any snapshot/restore scope
  (or an `IndexLog` over another store with the same contract).
- **The signing trait.** `CertificateSignature::sign(msg, &keypair) -> Self` is static, takes
  `&`, and cannot fail. A stateful key needs a fallible signing path, or a policy for
  `Exhausted` / `Poisoned` / `ReservationUnavailable`. `Signer` is internally synchronized, so `&`
  works.
- **Duplicate key copies.** The node builds the same secp key twice, once for consensus and once
  for the router. An XMSS key must exist once per process: share one `Arc<Signer>`.
- **Index state must live outside the keystore.** The keystore derives post-quantum seeds
  deterministically from `pq_root`, so restoring the keystore recreates the same key. The
  `UnknownKeyState` check is the protection here.
- **Threading fits.** Signing is synchronous on the consensus thread. Background work fits the
  codebase's pattern of dedicated `std::thread`s. Keygen and rebuild use the global rayon pool,
  which the node already sizes to 8 threads.
- **Signature size.** Raptorcast hard-codes `SIGNATURE_SIZE = 65`.

## Measured performance

Ryzen 9 7950X (Zen4), 4.5 GHz pinned; signing and verification single-threaded; keygen and open
on 8 threads (rayon). Numbers come from `cargo bench --bench xmss`. Sign latency is the
critical path, with maintenance run between signatures.

**XMSSMT-SHA2_60/6_256** (signature 14,824 bytes):

| chain cache | memory (bottom layer) | sign p50 | sign p99 | maintenance per signature |
|---|---|---|---|---|
| none | – | 34.8 µs | 40.1 µs | 73 µs |
| s = 16 | ~2.2 MiB | 34.0 µs | 39.5 µs | 78 µs |
| s = 4 (default) | ~8.9 MiB | 8.6 µs | 11.0 µs | 80 µs |
| s = 2 | ~17.8 MiB | 4.4 µs | 5.6 µs | 83 µs |
| s = 1 | ~35.6 MiB | **1.5 µs** | **2.0 µs** | 87 µs |

- **Other memory:** about 0.7 MiB of tree caches (6 current and 5 next subtrees of 64 KiB each).
- **Signing max:** about 10 µs, once per 1024 signatures, at the bottom-tree rollover.
- **Key generation:** 11 ms (top tree only). `Signer::open` (rebuild): ~60 ms.
- **Verification:** 244 µs full; **41 µs** with `Verifier` once the subtree's upper layers are
  cached.
- **Sustained signing rate:** limited by maintenance, at ~11–13 K signatures/s per maintenance
  thread. Paced load (`examples/xmss_load.rs`, s = 4, one maintenance thread per 10 K/s):

  | rate | maintenance threads | sign p99 | sign max |
  |---|---|---|---|
  | 10 K/s | 1 | 10.7 µs | 16 µs |
  | 20 K/s | 2 | 10.9 µs | 23 µs |
  | 30 K/s | 3 | 11.3 µs | 53 µs |
  | 60 K/s | 6 | 11.5 µs | 1.4 ms (rollover catch-up) |

  With extra threads, maintenance scales almost linearly up to the core count. A run on a busy
  machine shows p99 of 12–14 µs at 10 K/s, the same for builds with and without the latest
  changes.

**XMSSMT-SHA2_60/12_256** (27,688 bytes): sign p50 is 3.1 µs at s = 1 and 9.8 µs at s = 4.
Maintenance is ~70 µs per signature, open takes 15 ms, verification is 469 µs full and 41 µs
cached.

The h' = 20 sets (40/2, 60/3) work, but the chain cache is disabled for them because it would need
gigabytes. Keygen and open take seconds on 16 cores.

## Testing

- `cargo test --release` runs:
  - every vector in `tests/vectors` reproduced byte-for-byte, signing and verification, for h' ≤ 10;
  - the 51 negative cases;
  - the liboqs KATs;
  - exhaustive signing of tiny custom keys, including index 2^h − 1, which xmss-reference and
    liboqs mishandle, under every cache and maintenance mode, each signature compared with a
    freshly rebuilt signer;
  - 2,100 sequential 20/4 signatures across rollovers, matching the reference vectors;
  - restart, reservation (including clamping for small keys), conflict, concurrency, and the
    caching verifier;
  - the file log: torn-write recovery, writes never landing on the only intact slot, and detection
    of a log file that was renamed over, unlinked, or overwritten in place;
  - log-failure backoff (no hang, no spin, recovery), a forked child refusing to sign, and
    `open_with_floor` refusing a floor past the end of the key;
  - the signer's consistency checks, each triggered by corrupting the signer's state directly;
  - verifier hardening (`tests/verify_hardening.rs`), on a signature from every parameter set.
    Flipping any bit of the index or randomizer, the first or last byte of any node, or any bit
    of the public key must be rejected by every verification path: `verify`, a `Verifier` with
    a warm cache, and `verify_batch` on a warm and on a cold `Verifier`. Every slice boundary
    of the encoding is next to one of those bytes. The same paths must also agree on 3,150
    structured inputs: the 150 valid vectors, plus spliced, swapped and duplicated nodes and
    layers, other indices, randomizers and messages, and wrong lengths. Each path gets its own
    `Verifier`, so that one path's cache cannot mask a bug in another.
- `cargo test --release -- --ignored` adds the h' = 20 keygen and signing vectors (minutes), and
  flipping every bit of two signatures per parameter set.

The storage tests also simulate stalled writes, lost acknowledgements, fatal background errors,
and failure between committing a recovery floor and reserving the first chunk. They exercise
both file slots and check that a retry can distinguish its own failed write from another
writer's update.

## Open items

- **Fault hardening.** Upper-layer root signatures are recomputed at every restart. A fault
  during that recomputation would make one OTS key sign two different roots. DESIGN.md §5.6
  proposes persisting them (MAC'd) and comparing on restart. Not implemented.
- **Zen5.** The batch planner uses a placeholder Zen5 cost model. Run
  `cargo bench --bench sha256 -- calibrate` on Zen5 hardware.
- **Maintenance efficiency.** It runs at ~75–87 µs per leaf against a ~58 µs ideal at 57
  cycles/compression. Candidates: a fused WOTS chain kernel (SHA-NI x3 state resident across the
  15 steps), partially constant message schedules, and fewer allocations.
- **Rollover spike.** The ~10 µs once per 1024 signatures could move to maintenance by
  precomputing the next upper-layer bytes.
- **Batch verification** (`verify_batch`, multi-key) is implemented and tested equivalent to
  `Verifier::verify`. Items with the same key, bottom subtree, bottom root and upper-layer bytes
  (every valid signature of one subtree) share one upper-layer computation, as a `Verifier` loop
  shares it through its cache. 32 signatures of one 60/6 subtree with a cold cache take 1.8 ms,
  the same as a loop; they took 9.4 ms before grouping. In the bench (64 signatures, 8 keys,
  8 per subtree) a cold batch costs 82 µs per signature, down from 254. Beyond that, batching
  is neutral on Zen4: 45 µs per signature warm, against 41 µs single. SHA-NI saturates at
  3–4 streams, and one signature's 67 chains already give that. It should pay off on Zen5 if the 16/32-lane AVX-512 kernels win there; check
  after calibration.
- **Where verify and maintenance time goes.** About 81% of leaf computation is the SHA-NI
  kernels and about 16% is block construction and gather/scatter in the chain loop. A fused
  chain kernel addresses the latter. Grouping chains to stay in L2 changed nothing; cache
  capacity is not the bottleneck.
- **h' = 20 chain cache.** A sliding window of upcoming bottom leaves, recomputed in the
  background at ~2× the maintenance cost.
- **Secret hygiene.** Seeds, midstates, chain-cache entries and hash scratch are wiped on drop.
  Scratch buffers that hold secret chain values are sized before use, so growing them never frees
  an unwiped buffer. The entries of signed leaves are wiped by maintenance; at most 32 wait for
  it, and past that `sign` wipes inline (~2 µs). Stack and register residue in the SIMD kernels
  is best effort. `mlock` / `MADV_DONTDUMP` for the chain cache is not done yet.
- **Concurrency.** Index allocation and cache pickup share one short critical section. That is
  fine at consensus rates, but not lock-free.
