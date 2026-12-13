# Design, part 2: tree traversal and batch width

This is part of the XMSS^MT design; [DESIGN.md](DESIGN.md) is the index. This file covers
sections 3 (traversal: BDS vs full caching vs chain caching) and 4 (exposing batch width).
Unit costs come from [design-spec.md](design-spec.md) §1; all-parameter-set tables are in
[design-params.md](design-params.md).

Unit costs used throughout (SHA-256 compressions, with midstates):

| item | compressions |
|---|---|
| leaf (WOTS pk + L-tree) | L = 4550 |
| tree node H | 6 |
| WOTS sign | 134 + 4·Σd: avg 2130, max 3974 |
| r + H_msg (mlen ≤ 55) | 1 + 3 = 4; only 1 is message-dependent (§4.3) |
| tree of height h' | T(h') = 2^h'·4550 + (2^h'−1)·6: 4.67 M for h' = 10 |

## 3. Traversal

Every signature needs, for each layer i: a WOTS signature (layer 0: on M'; layer i ≥ 1: on the
root of the layer-(i−1) tree) and the h'-node auth path. For layers ≥ 1 both change only when
the layer below rolls over to a new tree, i.e. every 2^(h'·i) signatures. All options below cache
the d−1 upper-layer WOTS signatures. They differ in how the auth paths and the layer-0 WOTS
signature are produced.

Key property used throughout: **every signature is a deterministic function of
(SK_SEED, SK_PRF, SEED, idx)**. Traversal state is only an accelerator. All traversal variants
must produce byte-identical signatures, which gives us differential testing for free (§8 in
DESIGN.md).

### 3.1 (a) BDS for XMSS^MT, as in xmss-reference `xmss_core_fast.c`

**Per-tree state** (`bds_state`): `auth[h']` (the current auth path), `keep[h'/2]`, `h'−k`
treehash instances `{h, next_idx, stackusage, completed, node}` sharing one stack of h'+1 nodes
(with `stacklevels`), `retain` (the right nodes of the top k levels, 2^k − k − 1 nodes), and
`next_leaf`. The secret key embeds `2d−1` such states (d current trees, d−1 NEXT trees under
construction) plus `d−1` cached WOTS signatures (the root of each current tree, signed by its
parent). The serialized size is `xmss_xmssmt_core_sk_bytes()`: 5.9 KiB to 37 KiB for these
parameter sets.

**Per signature** (`xmssmt_core_sign`):

1. Copy the layer-0 WOTS signature (computed now) and all `auth[]` and cached WOTS signatures into
   the output.
2. One mandatory leaf for NEXT_0 (`bds_state_update`).
3. For each layer i bottom-up:
   - If layer i is not at the end of its tree: run `bds_round` (layer 0 always; layer i only when
     the layer below just rolled over). `bds_round` computes the auth path for leaf+1. With
     τ = the position of the lowest 0 bit of the leaf index: if τ = 0, compute one full leaf;
     otherwise one H from `auth[τ−1]` and `keep`, take the lower auth nodes from treehash/retain,
     and restart treehash instances at `leaf + 1 + 3·2^j`. Then `bds_treehash_update` spends up
     to the remaining budget (initially (h'−k)/2 per signature; each update = 1 leaf + merges)
     on the instance with the lowest tail node. Leftover budget flows to the next layer up, which
     also gets one NEXT_i leaf if budget remains.
   - Else (rollover): swap NEXT_i into current, WOTS-sign the new root with layer i+1 (counted as
     one update), and reset NEXT_i.

[HRB13] states the conditions under which this "distributed signature generation" is guaranteed
to finish upper-layer work in time: `(h'−k)/2 ≥ d−1` (enough budget to sign d−1 new roots in one
signature) and `(h_{i+1} − k_{i+1} + 6)/2 ≤ 2^(h_i − k_i + 1)`. The first fails for **every h' = 5
set** (budget 2 vs d−1 = 3, 7, 11) and for 60/6 unless k = 0 (budget 5 = d−1).

**Simulation.** I ported the control flow of `xmss_core_fast.c` (keygen `treehash_init`,
`bds_round`, `bds_treehash_update`, `bds_state_update`, the XMSS^MT sign loop with the NEXT
swap and the unsigned budget wrap) to Python. Node values are symbolic `(layer, tree, height,
index)` tuples, and H checks that its inputs are the correct siblings. That verifies every auth
path and cached root signature at every index and counts leaves and H per signature. The source
is in [design-appendix-scripts.md](design-appendix-scripts.md); a test that corrupts one treehash
node confirms the checker detects errors. Results:

| set | k | leaves/sig avg | leaves/sig max | compressions/sig avg | worst (model) | state | outcome |
|---|---|---|---|---|---|---|---|
| 20/2 | 0 / 4 / 8 | 5.00 / 4.38 / 2.49 | 7 / 5 / 3 | 24.9 K / 22.1 K / 13.5 K | 39.9 K / 30.8 K / 21.7 K | 5.9 / 6.4 / 28.1 KiB | ok, full 2^20 |
| 40/4 | 0 / 4 | 5.01 / 4.38 | 7 / 5 | 24.9 K / 22.1 K | 47.9 K / 38.7 K | 14.9 / 16.2 KiB | ok, 2.2 M sigs |
| **60/6** | **0** / 2 / 4 | 5.01 / 5.01 / 4.38 | 7 / 6 / 5 | **24.9 K** / 24.9 K / 22.1 K | **55.8 K** / 51.3 K / 46.7 K | 23.9 / 23.4 / 26.0 KiB | ok, 2.2 M sigs |
| 40/2 | 0 / 8 | 9.96 / 7.49 | 12 / 8 | 47.5 K / 36.3 K | 62.7 K / 44.5 K | 9.4 / 31.6 KiB | ok, 2.2 M sigs |
| 60/3 | 0 / 6 | 10.14 / 8.47 | 12 / 9 | 48.3 K / 40.7 K | 66.7 K / 53.0 K | 16.2 / 24.0 KiB | ok, 2.2 M sigs |
| 20/4 | 0 (=1) | 2.65 | 8 | 14.2 K | 52.4 K | 10.7 KiB | ok, full 2^20 |
| 20/4 | 3 | 2.39 | 5 | 13.1 K | 38.7 K | 10.8 KiB | **invalid from idx 2^15** |
| 40/8 | 0, 1 | 2.65 | 12 | 14.2 K | 86.6 K | 23.9 KiB | **invalid from idx 2^20** |
| 60/12 | 0, 1, 3 | 2.65 | 16 | 14.3 K | 120.7 K | 37 KiB | **invalid from idx 2^20 (k=3: 2^15)** |

"compressions/sig" = 4 + WOTS sign (avg 2130) + leaves·4550 + H·6 + rollover WOTS signs. "worst"
uses the maxima of each term, including d−1 rollover WOTS signatures (all layers roll over at
idx ≡ −1 mod 2^(h'(d−1))).

**Suspected bug in xmss-reference and liboqs.** The invalid cases are caused by the guard
`states[params->d + i].next_leaf < (1ULL << params->full_height)` in the NEXT_i update. It
compares against `full_height` instead of `tree_height`, so a *completed* NEXT_1 keeps "spending"
one update per signature (`bds_state_update` returns −1 without work, but `updates--` still
runs). With a budget of 2 (h' = 5), NEXT_2.. starve. NEXT_3 is incomplete when layers 0..3 roll
over at idx 2^20, which yields a wrong layer-3 auth path and a layer-4 signature over a wrong
root. With the guard changed to `tree_height` the simulation is clean for 40/8, 60/12 and 20/4
k=3, and the worst case drops to 8 leaves/sig. The same line is in liboqs
(`src/sig_stfl/xmss/external/xmss_core_fast.c:1078`), which ships 40/8 and 60/12. **This comes
from the simulation only; I have not run the C code.** It is easy to confirm: run
xmss-reference's `xmssmt_fast` test for XMSSMT-SHA2_40/8_256 past 2^20 signatures and verify.
It does not affect existing KATs (they sign at idx 0 or on a fresh key at 2^(h−1) via
`xmss_core.c`). The takeaway for us: do not port the reference's XMSS^MT BDS scheduler. If we
implement BDS, implement HRB13's schedule and test it with the symbolic simulator approach
(§8).

**Latency vs throughput.** In the reference, all BDS work runs inside `sign()`. Per-signature cost
for 60/6 at k = 0 is ~25 K compressions avg and ~56 K worst. The update could be deferred until
after the signature is released (the auth path for idx was computed in the previous round), so
latency drops to "WOTS sign" while throughput stays the same. The **leaf schedule is
data-independent**: which leaves are computed in round j depends only on j (and h', k, d). A
dry run of the scheduler therefore lists the leaves of the next R rounds, and those can be
computed in wide batches on many cores. The state machine itself is strictly sequential per key:
round j+1 needs round j. That limits multi-threaded signing on one key and complicates crash
rebuild. To rebuild BDS state at an arbitrary index, you compute the current tree of each layer
and derive treehash/keep/retain "as of leaf j". That costs about the same as rebuilding (b) and
needs a separate, rarely exercised code path.

### 3.2 (b) Full subtree caching

Store all `2^(h'+1) − 1` nodes of each layer's current tree: 64 KiB for h' = 10, 2 KiB for h' = 5,
64 MiB for h' = 20. Build each layer's NEXT tree incrementally (NEXT_0: one leaf per signature;
NEXT_i: 2^h' leaves over 2^(h'(i+1)) signatures). When NEXT_i completes, compute the layer-(i+1)
WOTS signature on its root, **once**, and persist it (public data; see §5.6 in
[design-state.md](design-state.md) on SP 800-208's "sign each root only once"). A rollover is
then a pointer swap.

- Per signature: foreground = r + H_msg + layer-0 WOTS sign (avg 2134, max 3978 compressions)
  + memcpy of auth paths and cached upper signatures. Background = 1 leaf + ~1 H + amortized
  upper-layer work (`Σ_{i≥1} T(h')/2^(h'(i+1)) + 2130/2^(h'i)`: ≈ 6 for h' = 10, ≈ 210 for
  h' = 5). Total: **6.7 K** (h' = 10, 20), **6.9 K** (h' = 5). That is 3.7x less than BDS k = 0
  for 60/6.
- Worst-case foreground is bounded by a WOTS sign (3978); there are no rollover spikes, because
  upper-layer root signatures are made when NEXT_i completes, long before use.
- Memory: d current + d−1 next trees + 2(d−1) cached WOTS signatures: 725 KiB for 60/6,
  320 MiB for 60/3.
- Scheduling: leaves are built in groups of 16 (1072 chains = exactly 67 full x16 batches). NEXT_0
  is built with slack, targeting completion ≥ 64 signatures before the current tree ends so its
  root signature and persistence happen early. If the signer outruns the builder (sustained load
  above the throughput limit), a signer that needs a not-yet-ready tree blocks, or helps build it.
  Optionally keep P complete bottom trees ready (64 KiB each) to absorb bursts of P·2^h'
  signatures.
- Variant (b') for h' = 20: store only levels ≥ t of each tree (64 KiB for t = 10) plus the
  current and next height-t bottom subtree. That costs 2 leaves/signature (one for NEXT, one to
  rebuild the next bottom subtree) and ~0.25 MiB/layer. This is effectively 60/6's work profile
  with 60/3's signature size.

### 3.3 (c) Plus a WOTS chain cache for the current bottom-layer tree

Building a leaf computes all 16 positions of all 67 chains anyway. **Keep them** for the bottom
layer instead of discarding them: 67·16·32 = 34,304 bytes/leaf. Signing layer 0 then needs no
WOTS hashing at all; the signature values are lookups.

- (c1), stride 1: 2^h'·34 KiB per bottom tree (33.5 MiB for h' = 10, 1.05 MiB for h' = 5;
  34 GiB for h' = 20, so not feasible there). The chain values come for free from the NEXT_0
  build (zero extra compressions). Slots are recycled: next-tree leaf j reuses slot j after
  current leaf j has been signed. Because NEXT_0 runs ahead of the signing index by a lookahead
  L, allocate 2^h' + L slots from a free list.
- (cs), stride s: store positions {0, s, 2s, …} and do ≤ s−1 F steps per chain at sign time:
  `E[Σ(d mod s)]` = 33.8 / 100 / 233 steps for s = 2 / 4 / 8, i.e. 135 / 401 / 931 foreground
  compressions, with memory reduced 2x / 4x / 8x. s = 16 is (b) without the PRF_keygen.
- Per signature: foreground = H_msg's message-dependent compressions (1 for a 32-byte digest,
  once r and the H_msg prefix are precomputed per reserved index; 4 if not) + base_w + memcpy
  (~15 KB for 60/6). Background = 1 leaf + ~1 H + upper amortized ≈ **4.57 K** (h' = 10). This is
  the minimum possible hashing per signature for this hypertree, since every leaf must be built
  once.
- Cache contents are **secret**: chain values below the published position allow forgeries.
  Allocate the slab with `mlock` (optional; RLIMIT_MEMLOCK) and `MADV_DONTDUMP`, wipe a slot
  right after its signature is assembled, and zeroize on drop.
- Memory bandwidth: 34 KB written per signature (≈10 GB/s at 280 K sig/s). That is fine on
  DDR5 servers. Use streaming stores for the slab writes so it does not evict the L2 working set.
- (c-window) for h' = 20: recompute chains for a sliding window of W upcoming leaves (+4154
  compressions/sig, W·34 KiB). Only relevant if an h' = 20 set is chosen.

### 3.4 Comparison (60/6; other sets in [design-params.md](design-params.md))

| | (a) BDS, ref. schedule, k = 0 | (b) full subtrees | (c1) + chain cache | (c4) stride 4 |
|---|---|---|---|---|
| compressions/sig, total avg | 24.9 K | 6.7 K | **4.57 K** | 4.97 K |
| foreground avg / worst | 24.9 K / 55.8 K inline (2.1 K / 4.0 K if deferred) | 2.1 K / 4.0 K | **1 to 4 / 4** | 405 / 808 |
| state memory | 24 KiB | 725 KiB | 34 MiB | 9 MiB |
| 16-core throughput (Zen4 placeholder) | 52 K/s | 194 K/s | **284 K/s** | 261 K/s |
| latency (Zen4 placeholder) | 280 µs avg, 620 µs worst inline | 27 µs | **≈0.2 µs** (+ WAL if not pre-reserved) | 6 µs |
| concurrent signers on one key | serialized state machine | yes (read-only caches) | yes | yes |
| crash rebuild from (seeds, idx) | special "BDS at j" builder | d + partial trees: 31 to 40 ms on 16 cores | same | same |
| rollover spike | up to d−1 WOTS signs in one sig | none | none | none |
| complexity | high (scheduler; ref. has the bug above) | low | low-moderate | low-moderate |

### 3.5 Recommendation

The user asked for BDS; BDS is the right tool when **memory** is the binding constraint (smart
cards, HSMs: tens of KiB). On Zen4/Zen5 servers memory is not the constraint (MiBs per key), and
BDS's price is 3.7x (vs b) to 5.5x (vs c1) more hashing per signature, a sequential state
machine, and a harder recovery story. Recommended plan:

1. **Default traversal: (c), full subtree caching plus a bottom-layer chain cache with
   configurable stride s ∈ {1, 2, 4, 8, 16}** (s = 16 is (b)). Default s = 1 for h' ≤ 10. This
   meets the goal behind "BDS for fast signing" (fast, bounded signing) better than BDS on this
   hardware: about 0.2 µs foreground per signature and ≈4.6 K compressions per signature
   amortized.
2. **Parameter preference: 60/6** (or 40/4 if 2^40 signatures suffice) over the h' = 20 sets.
   60/3 saves 6.4 KB/signature but costs 11 s keygen and up to 18 s restart rebuild on 16 cores
   (vs 22 ms / 40 ms), 320 MiB of tree cache or the (b') 2-leaves/sig variant, and no
   chain cache.
3. **BDS as an optional, later `Traversal` implementation** for memory-constrained deployments,
   if the user confirms one exists. Implement HRB13's schedule, not a port of
   `xmss_core_fast.c`. Validate it with the symbolic simulator and differential tests against
   (c).

### 3.6 Upper-layer rollovers

- (b)/(c): NEXT_i for i ≥ 1 needs 2^h' leaves over 2^(h'(i+1)) signatures, i.e. 0.001 leaf/sig
  for h' = 10. Its root is signed by layer i+1 (one WOTS sign, ≈2.1 K) as soon as it completes,
  typically 2^(h'(i+1)) − 2^h' signatures before it is needed. Both the new root signature and the
  new tree are published to signers by an atomic pointer swap at the rollover index. The work is
  spread over the background scheduler (lowest priority after NEXT_0). Persist the new root
  signature through the artifact store before first use (§5.6).
- BDS (reference): rollover WOTS signs run synchronously in the signature that crosses the
  boundary (up to d−1 of them for idx ≡ −1 mod 2^(h'(d−1))). That is the 55.8 K worst case above.

### 3.7 Deferred and background work

- A **maintenance executor** (N_bg threads, configurable, default `min(cores, 4)`, growing under
  lag) runs jobs in priority order: (1) a NEXT_0 leaf group needed soonest, (2) chain-cache refill
  (c-window only), (3) NEXT_i (i ≥ 1) leaf groups, (4) WOTS signatures of completed NEXT_i roots,
  (5) look-ahead r/H_msg-prefix precomputation for reserved indices.
- Signer threads do no maintenance unless they would otherwise block on it ("help" policy).
- `status()` exposes the lag (how many signatures remain before the next bottom tree is needed vs
  its progress) for monitoring.

## 4. Exposing batch width

The x16 kernels want ≥ 16 independent jobs in lockstep, ideally with equal step counts. At the
placeholder numbers, one x16 compression call costs 16·c16 = 800 cycles (Zen4) and a single
SHA-NI compression costs c_ni ≈ 130. Below ≈ 6 jobs per call, SHA-NI single-stream wins (break-even
width w* = 16·c16 / c_ni ≈ 6.2 on Zen4 and ≈ 3.1 on Zen5); multi-stream SHA-NI may move this. The
planner should make that choice; the XMSS layer's job is to present wide, homogeneous batches.

### 4.1 What is address-only (can always be batched up front)

All PRFs keyed with SEED (every F/H key and bitmask), every F/H block 1, every PRF_keygen, r, and
the first two H_msg blocks depend only on addresses and the index. Only the second F block, the
2nd and 3rd H blocks, and H_msg's message blocks are data-dependent. Per chain step, 3 of 4
compressions are address-only; per H, 4 of 6. In a fused chain kernel the address-only
compressions are simply interleaved with the data compression of the same lane, so there is no
need to stage them through memory. Staging (separate batches) is only useful where the data path
is too narrow to fill lanes (verify, §4.4).

### 4.2 Keygen

Dependency structure: leaves are independent → L-trees (per leaf) → tree levels (2^(h'−t) nodes
at level t) → root. The d layer-0..d−1 leftmost trees are independent of each other. The d−1
root signatures need the lower root; we compute them after all trees, for ≈2.1 K compressions
each, which is negligible.

- Width: d·2^h'·67 chains, all exactly 15 steps (411,648 for 60/6) → perfect lockstep.
- Work unit: a **leaf group of 16 leaves** = 1072 chains = 67 full x16 chain batches (each with
  fused PRF_keygen + 15 steps × 4 compressions = 62 compressions per lane), then 16 L-trees with
  level widths 528, 272, 128, 64, 32, 16, 16 (all multiples of 16), then a height-4 subtree
  (8+4+2+1 H) and merges into the treehash stack. Tree levels above the groups are narrow, but
  they are only 2^(h'−4) − 1 H per tree (63 for h' = 10), which is noise.
- Threads: split each tree into 2^h'/16 groups (64 for h' = 10) and spread the groups of all d
  trees over the pool (384 tasks for 60/6). Per-thread working set: 1072·32 B chain ends plus
  L-tree scratch, well inside L2. With (c) the bottom tree's chain values are streamed to the
  slab.

### 4.3 Sign, including state updates

- Foreground for (c1): `r` and `C(C(IV, B1), B2)` of H_msg are index-only and are precomputed in
  batches for reserved indices (width = reservation window). The only message-dependent work is
  H_msg's message blocks (1 compression for mlen ≤ 55, done with SHA-NI single-stream), then
  base_w and lookups.
- Foreground for (b)/(cs): the layer-0 WOTS chains are **ragged** (67 chains with d[i] ∈ 0..15
  steps). Sorted lockstep batches of 16 achieve 82% lane utilization (MC); lane refill (a lane
  that finishes loads the next pending chain; supported by the SoA kernel with per-lane masks)
  approaches 100% except at the tail. Single signature: 67 chains ≈ 5 x16 lanes-groups, about
  10 + 139 x16 calls ≈ 119 K cycles (Zen4 placeholder).
- **Batch signing** (`sign_batch(&[msg])`): k messages get k consecutive indices. Their H_msg
  jobs form a k-wide batch (3 per-job blocks each, which fits the batch contract exactly for
  mlen ≤ 55), and for (b) their WOTS chains form one 67k-wide ragged pool. Signatures for
  different indices are independent given the read-only caches, so this is just a wider batch.
  Worth supporting from day one.
- Background: NEXT_0 leaves in groups of 16 (see 4.2). **The set of leaves a signature "needs" is
  known up front**: for (b)/(c), signing idx needs nothing new on the critical path, and the
  background schedule (NEXT_0 leaf `idx mod 2^h'` of tree `(idx >> h') + 1`) is a pure function of
  idx. For BDS the leaf schedule is also a function of idx only (§3.1), so a dry run can batch
  future rounds' leaves.

### 4.4 Verify

Dependency structure: H_msg → layer 0 [WOTS pkFromSig (67 ragged chains, 15 − d[i] steps) →
L-tree (widths 33, 17, 8, 4, 2, 1, 1) → auth path (h' sequential H)] → root_0 is layer 1's
message → … d sequential stages. Width shrinks from 67 to 1 within each stage and resets at the
next. Restructuring:

- **Up front, from idx alone:** all address-only parts of all L-tree and auth-path H calls of
  all d layers: d·(66+h')·4 compressions (1824 for 60/6), one wide batch. The chain
  address-only parts are known for layer 0 after H_msg. For layer i ≥ 1 the start positions
  depend on root_{i−1}, so either wait (no waste) or speculatively compute all 15 positions
  (about 2x the address work). Default: wait.
- **Per stage:** chain data path at ragged width ≤ 67 (lane refill), L-tree data path (2
  compressions per H, widths as above; levels < 6 jobs go to SHA-NI), auth path data
  (2 compressions per level, width 1, SHA-NI).
- Single-signature latency (Zen4 placeholders): ≈190 µs for 60/6 (≈100 µs Zen5). The narrow
  auth-path climb is 2h'·c_ni per layer.
- **Batch verification** (`verify_batch`): process k signatures layer by layer in lockstep:
  chains 67k wide, L-trees 33k, auth paths k wide. For k ≥ 16 every stage fills x16. Throughput
  then approaches `C_verify · c16` per signature: 87 K sig/s on 16 cores for 60/6 (Zen4
  placeholder). There is no algebraic batch-verification shortcut for hash-based signatures; this
  is purely SIMD batching, but worthwhile if any consumer verifies in bulk.
- **Upper-layer memoization** for verifiers that see many signatures from one key: all
  signatures in the same bottom tree share layers 1..d−1 byte for byte. A small cache keyed by
  `(pk, layer, tree, leaf, input_root, H(sig_part))` → `output_root` turns 60/6 verification from
  6 layers into ~1 layer for the 1023 of 1024 signatures that follow the first. This is
  memoization of a deterministic function, so it is safe. Opt-in (`Verifier` object).
- Optional, from [BHRV21] "Rapidly Verifiable XMSS Signatures": the signer may grind r (the
  verifier does not check how r was derived) to make layer 0 cheaper to verify. This breaks
  r = PRF(SK_PRF, idx) KAT reproducibility, so it should be off by default. Only interesting if
  verification on constrained devices matters.
