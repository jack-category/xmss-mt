# Design, part 1: spec digest and SK derivation

This is part of the XMSS^MT design; [DESIGN.md](DESIGN.md) is the index. This file covers
sections 1 (spec digest for interop) and 2 (secret-key derivation).

Scope: XMSS^MT with SHA-256, n = 32, w = 16 (RFC 8391 Table 4, "REQUIRED" sets; SP 800-208
Table 11). Everything below is stated in the **SHA-256 word representation** used by the
batch-hash layer: a hash value is `[u32; 8]`, a block is `[u32; 16]`, both in SHA-256
big-endian word order. A 32-byte value `X` maps to words `X[4i..4i+4]` read big-endian. We keep
every n-byte value (seeds, nodes, chain values, roots) in word form internally and convert to
bytes only at the I/O boundary (signature, public key, secret key encodings, message bytes).
XOR with bitmasks commutes with this conversion, so no byte swaps are needed anywhere in the
hash pipeline.

## 1. Spec digest

### 1.1 Constants

| symbol | value | note |
|---|---|---|
| n | 32 | bytes per hash value |
| w, lg w | 16, 4 | Winternitz parameter |
| len_1 | 64 | 8n / lg w |
| len_2 | 3 | floor(log_16(64 * 15)) + 1 |
| len | 67 | chains per WOTS+ key |
| h, d, h' | see below | h' = h/d is the height of every XMSS tree in the hypertree |
| idx bytes | ceil(h/8) | 3 for h=20, 5 for h=40, 8 for h=60 |

| name | OID (u32, BE in encodings) | h | d | h' |
|---|---|---|---|---|
| XMSSMT-SHA2_20/2_256 | 0x00000001 | 20 | 2 | 10 |
| XMSSMT-SHA2_20/4_256 | 0x00000002 | 20 | 4 | 5 |
| XMSSMT-SHA2_40/2_256 | 0x00000003 | 40 | 2 | 20 |
| XMSSMT-SHA2_40/4_256 | 0x00000004 | 40 | 4 | 10 |
| XMSSMT-SHA2_40/8_256 | 0x00000005 | 40 | 8 | 5 |
| XMSSMT-SHA2_60/3_256 | 0x00000006 | 60 | 3 | 20 |
| XMSSMT-SHA2_60/6_256 | 0x00000007 | 60 | 6 | 10 |
| XMSSMT-SHA2_60/12_256 | 0x00000008 | 60 | 12 | 5 |

The XMSS^MT OID space is separate from the single-tree XMSS OID space (XMSS-SHA2_10_256 is also
0x00000001). The public key must carry the OID and the API must never accept an XMSS OID where an
XMSS^MT OID is expected.

### 1.2 toByte and index encodings

`toByte(x, y)` is the y-byte big-endian encoding of x (RFC 8391 §2.4).

- `toByte(k, 32)` for the function-domain prefix k in {0,1,2,3,4}: words `[0,0,0,0,0,0,0,k]`.
- `toByte(idx, 32)` (input to the r PRF) and `toByte(idx, n)` (third part of the H_msg key; n = 32,
  so it is the same string): words `[0,0,0,0,0,0, idx >> 32, idx & 0xffff_ffff]`. idx < 2^60.
- `idx_sig` in the signature: `ceil(h/8)` bytes, big-endian.
- OID: 4 bytes big-endian (xmss-reference and liboqs store it BE in both pk and sk).

The verifier should reject `idx_sig >= 2^h` explicitly. With 8 index bytes and h = 60 the top
4 bits can be set; the reference does not check, but such a signature lands on a nonexistent
top-layer tree and fails the root comparison anyway, so the explicit check does not change the
accept set.

### 1.3 ADRS (RFC 8391 §2.5)

Eight 32-bit words. Because SHA-256 words are big-endian, **ADRS word i is SHA-256 word i
verbatim**: no conversion at all.

| word | OTS (type 0) | L-tree (type 1) | hash tree (type 2) |
|---|---|---|---|
| 0 | layer | layer | layer |
| 1 | tree >> 32 | tree >> 32 | tree >> 32 |
| 2 | tree & 0xffffffff | tree & 0xffffffff | tree & 0xffffffff |
| 3 | 0 | 1 | 2 |
| 4 | OTS index (leaf in tree) | L-tree index (leaf in tree) | 0 (padding) |
| 5 | chain index i (0..66) | tree height of the **inputs** | tree height of the **inputs** |
| 6 | hash index (step) | tree index of the **output** node | tree index of the **output** node |
| 7 | keyAndMask (0 key, 1 mask) | keyAndMask (0 key, 1 BM_0, 2 BM_1) | keyAndMask (0, 1, 2) |

- Layer i of signature idx: tree address `idx >> (h' * (i + 1))`, leaf index
  `(idx >> (h' * i)) & (2^h' - 1)`. For 60/6 the bottom-layer tree address goes up to 2^50, so
  both tree words are used.
- Chain step: the F call that maps chain position p to p+1 uses hash index **p**
  (RFC Alg. 2 `setHashAddress(i + s - 1)`).
- Tree node: the node at height j+1 and index i is `RAND_HASH(node(j, 2i), node(j, 2i+1))` with
  word 5 = j (input height) and word 6 = i (output index). The same convention holds for the
  L-tree (`pk[i] = RAND_HASH(pk[2i], pk[2i+1])`, word 6 = i) and for `XMSS_rootFromSig`.
- setType: RFC 8391 says `setType()` zeroes the four following words. xmss-reference deliberately
  does not (commit 42a2e8a, "Make addr type switching not zero out remainder") but sets every
  field before each hash call, so the hash inputs agree. We build every ADRS from a typed
  constructor that writes all 8 words. Then there is never a stale field, and the batch kernels
  can build ADRS words in-register from (layer, tree, type, w4, w5, w6, w7) without
  read-modify-write.
- PRF_keygen (below) uses the OTS ADRS with chain = i, **hash = 0, keyAndMask = 0** written
  explicitly (xmss-reference `expand_seed` sets both).

### 1.4 The five keyed functions: word layout and compression structure

Notation: `IV` is the SHA-256 initial value, `C(cv, B)` one compression, `0^k` k zero words.
Padding blocks for the two message lengths that occur:

- 96-byte message (PRF, F): the final block is `[m0..m7] ‖ pad96` with
  `pad96 = [0x80000000, 0^6, 0x00000300]` (8 words; 768-bit length).
- 128-byte message (H, PRF_keygen): the final block is the constant
  `PAD128 = [0x80000000, 0^14, 0x00000400]` (1024 bits). Its **content** is constant, but it
  still costs one compression per call because the chaining value differs.

Midstates (computed once per key; the first two are **secret-equivalent** and must be zeroized):

| midstate | definition | secrecy |
|---|---|---|
| `MS_kg` | `C(IV, [0^7, 4, SK_SEED])` | secret |
| `MS_prf` | `C(IV, [0^7, 3, SK_PRF])` | secret |
| `MS_pub` | `C(IV, [0^7, 3, SEED])` | public |

| function (RFC 8391 §5.1, SP 800-208 §5.1) | bytes | blocks | block 1 | block 2 | block 3+ | compressions per call | of which address/index-only | data-dependent (serial) |
|---|---|---|---|---|---|---|---|---|
| `PRF(SEED, ADRS)`: key or bitmask | 96 | 2 | `[0^7,3,SEED]`: shared, `MS_pub` | `[ADRS, pad96]`: per call | none | **1** | 1 | 0 |
| `PRF(SK_PRF, toByte(idx,32))` = r | 96 | 2 | `[0^7,3,SK_PRF]`: shared, `MS_prf` | `[0^6, idx_hi, idx_lo, pad96]` | none | **1** | 1 (index-only) | 0 |
| `PRF_keygen(SK_SEED, SEED ‖ ADRS)` | 128 | 3 | `[0^7,4,SK_SEED]`: shared, `MS_kg` | `[SEED, ADRS]`: per call | `PAD128`: shared content | **2** | 2 | 0 |
| `F(KEY, M ⊕ BM)`, one chain step | 96 | 2 | `[0^8, KEY]`: per call, address-only | `[M ⊕ BM, pad96]`: per call | none | 2 + 2 PRF = **4** | 3 (KEY, BM, block 1) | **1** |
| `H(KEY, (L ⊕ BM0) ‖ (R ⊕ BM1))`, `RAND_HASH` | 128 | 3 | `[0^7,1, KEY]`: per call, address-only | `[L ⊕ BM0, R ⊕ BM1]` | `PAD128`: shared content | 3 + 3 PRF = **6** | 4 (KEY, BM0, BM1, block 1) | **2** |
| `H_msg(r ‖ root ‖ toByte(idx,32), M)` | 128 + mlen | 2 + ceil((mlen+9)/64) | `[0^7,2, r]`: per signature | `[root, 0^6, idx_hi, idx_lo]` | M bytes (BE words) + standard padding, total length 8(128+mlen) bits | **3** for mlen ≤ 55; 4 for mlen ≤ 119 | 0 | all |

Notes:

- F's first block is `toByte(0,32) ‖ KEY`, i.e. eight zero words followed by KEY. It depends only
  on the address (through KEY), so a fused kernel computes `KEY`, `BM` and `C(IV, [0^8, KEY])`
  without waiting for the chain value. The **serial chain depth is one compression per step**
  (not four).
- H likewise has a dependency depth of 2 data compressions per tree level. All PRFs and block 1
  are known as soon as the address is known.
- There is no midstate opportunity in H_msg: r (per signature) sits in block 1. Within one
  signature, r and the 2nd prefix block depend only on idx, so `C(C(IV, B1), B2)` can be
  precomputed when the index is reserved. That leaves `ceil((mlen+9)/64)` message-dependent
  compressions, 1 for a 32-byte digest.
- Without midstates the counts would be PRF 2, PRF_keygen 3, F 6, H 9, and a leaf 6825 instead
  of 4550 compressions (1.5x). The batch layer's "shared CV" jobs are exactly this optimization.

Mapping to the batch-hash contract (initial CV shared or per-job, then 1..=3 blocks each shared
or per-job):

| function | initial CV | blocks |
|---|---|---|
| PRF(SEED, ·) | shared `MS_pub` | 1 per-job |
| r | shared `MS_prf` | 1 per-job |
| PRF_keygen | shared `MS_kg` | per-job `[SEED, ADRS]`, shared `PAD128` |
| F, split form | shared IV | per-job `[0^8,KEY]`, per-job `[M⊕BM, pad96]` |
| H, split form | shared IV | per-job, per-job, shared `PAD128` |
| H_msg, mlen ≤ 55 | shared IV | 3 per-job |
| H_msg, longer | per-job CV from the previous call | chained calls of ≤ 3 blocks (or a byte-oriented SHA-NI stream) |

The hot paths (WOTS chains, L-trees, tree nodes) should use the **fused SoA 16-lane kernels**
instead of the generic contract: the chain value stays in zmm registers across the 4
compressions of a step and across all steps, and the ADRS words are generated per lane in
registers (only words 4..7 vary within a batch; words 0..3 are broadcast).

### 1.5 base_w and checksum

For the n-byte message M' in word form `Mw[0..8]`:

```
d[k] = (Mw[k / 8] >> (28 - 4 * (k % 8))) & 15            for k in 0..64   (high nibble first)
csum = Σ_{k<64} (15 - d[k])                               0 ≤ csum ≤ 960 (erratum 6821)
csum <<= 4          // 8 - ((len_2 * lg w) mod 8) = 8 - (12 mod 8) = 4
// toByte(csum, 2) then base_w(., 16, 3) takes the top 3 nibbles of the 16-bit value:
d[64] = (csum >> 12) & 15;  d[65] = (csum >> 8) & 15;  d[66] = (csum >> 4) & 15
```

Equivalently, `d[64..67]` are the three nibbles of the unshifted 12-bit checksum, MSB first.
Erratum 7412 (Alg. 1 `bits = 8`) is cosmetic. Erratum 8534 warns that the construction is broken
when `len_2 * lg w ≡ 0 (mod 8)` (e.g. w = 256); that does not apply to w = 16.

Useful statistics (Monte Carlo over 200k random digests; exact extremes by enumeration):
`E[Σ d] = 499.0` (σ 39), max 960, min 15; `E[Σ (15 - d)] = 506.0`.

### 1.6 WOTS+ (with the RFC errata 8382/8383/8396 argument-order fixes, which do not affect bytes)

```
sk[i]  = PRF_keygen(SK_SEED, SEED ‖ ADRS_ots(layer, tree, leaf, chain=i, hash=0, kam=0))   // see §2
chain(X, p, s): for q in p..p+s { KEY = PRF(SEED, ADRS{hash=q, kam=0});
                                  BM  = PRF(SEED, ADRS{hash=q, kam=1});
                                  X   = F(KEY, X ⊕ BM) }
pk[i]  = chain(sk[i], 0, 15)
sig[i] = chain(sk[i], 0, d[i])
pkFromSig[i] = chain(sig[i], d[i], 15 - d[i])
```

| WOTS operation | compressions | serial depth (data) |
|---|---|---|
| secret key (67 PRF_keygen) | 134 | 0 (address-only) |
| public key, `WOTS_genPK` incl. sk | 134 + 67·15·4 = **4154** | 15 |
| sign | 134 + 4·Σd: avg 2130, max 3974 | max d[i] ≤ 15 |
| pkFromSig | 4·Σ(15-d): avg 2024, max 3960 | ≤ 15 |

### 1.7 L-tree (RFC 8391 Alg. 8)

67 inputs, ADRS type 1 with word 4 = leaf index. Level sizes: 67 → 34 (33 H + carry) → 17 →
9 (8 H + carry) → 5 (4 H + carry) → 3 (2 H + carry) → 2 (1 H + carry) → 1. That is **66 H in 7
levels** (word 5 = 0..6), 396 compressions, data depth 14. The odd last node is copied up
unhashed. Its index at the next height is `floor(len'/2)` and it gets no address of its own.
This is the classic interop bug, so test it explicitly with a vector.

Leaf = WOTS_genPK + L-tree = **4550 compressions**.

### 1.8 Merkle tree, treehash, auth path, root from signature

- `node(0, j)` = L-tree output of leaf j. `node(t+1, i) = H(node(t, 2i), node(t, 2i+1))`,
  ADRS type 2, word 5 = t, word 6 = i.
- Tree of height h': 2^h' leaves + (2^h' − 1) H = `2^h'·4550 + (2^h'−1)·6` compressions:
  4.67 M for h' = 10, 146 K for h' = 5, 4.78 G for h' = 20.
- `auth[t] = node(t, (leaf >> t) ^ 1)` for t in 0..h'.
- `XMSS_rootFromSig` (RFC Alg. 13): at height k, if bit k of the leaf index is 0, then
  `H(node, auth[k])`, otherwise `H(auth[k], node)`, with word 6 = (leaf >> (k+1)).
- RFC Alg. 9 (treeHash) requires `s % 2^t == 0`; its errata (5572, 5573) are argument-order and
  "may return −1" fixes only.

### 1.9 XMSS^MT keys and signatures

- Random inputs: SK_SEED, SK_PRF, SEED (= PUB_SEED), 32 bytes each.
- `root` = root of tree (layer d−1, tree 0).
- **Public key** = `OID (4, BE) ‖ root (32) ‖ SEED (32)` = 68 bytes (RFC §4.2.2 figure; the
  xmss-reference/liboqs `pk` likewise).
- **Signature** = `idx_sig (ceil(h/8)) ‖ r (32) ‖ Σ_{layer=0}^{d-1} [WOTS sig (67·32 = 2144) ‖
  auth (h'·32)]`; length `ceil(h/8) + 32 + d·(67 + h')·32` (4963, 9251, 5605, 9893, 18469, 8392,
  14824, 27688 bytes, matching RFC Table 5).
- **Sign** (RFC Alg. 16): `r = PRF(SK_PRF, toByte(idx,32))`;
  `M' = H_msg(r ‖ root ‖ toByte(idx, 32), M)`; layer 0 WOTS-signs M' with key
  (0, idx >> h', idx mod 2^h'); layer i ≥ 1 WOTS-signs the root of the layer-(i−1) tree.
- **Verify** (RFC Alg. 17): recompute M', then for each layer pkFromSig → L-tree → rootFromSig,
  feeding each root as the next layer's message; compare the final root with pk.root.
  Each layer costs `4·Σ(15−d) + 396 + 6h'` compressions; the total is `3 + Σ_layers(...)`.
- **Secret key** contents are not specified by the RFC (§4.2.2: "does not define any specific
  format"). xmss-reference's layout (minus BDS state) is `OID ‖ idx ‖ SK_SEED ‖ SK_PRF ‖ root ‖
  SEED`; xmss_core_fast.c and liboqs append the serialized BDS state (6002 bytes total for 20/2).
- **Index range**: RFC: idx_MT is "a number between 0 and 2^h − 1". xmss-reference wipes the
  in-memory key once `idx >= 2^h − 1`, before computing that signature, so the last index is not
  usable in practice there. liboqs KATs report `max = 2^h − 1`. We propose to allow the full 2^h
  indices but expose `max_signatures()` so that tests comparing "remaining" counters can adapt.
  This only matters for h = 20 exhaustion tests.

## 2. Secret-key derivation

Pseudorandom WOTS+ key generation does not affect verification interop (RFC §3.1.7, §4.2.6).
It does determine whether `pk` and signatures produced from given seeds match KATs. Three
variants exist:

| variant | definition | per-leaf cost | users |
|---|---|---|---|
| RFC 8391 suggestion (§3.1.7, §4.1.11, §4.2.6) | `S[x][y] = PRF(PRF(S, toByte(y,32)), toByte(x,32))`, `S_ots[i] = PRF(S, toByte(i,32))`, `sk[j] = PRF(S_ots, toByte(j,32))` | n/a | text only; not what the reference code did |
| **old xmss-reference** (2017 to 2020-04) | `S_ots = PRF(SK_SEED, ADRS_ots(layer, tree, leaf; chain = hash = kam = 0))`; `sk[i] = PRF(S_ots, toByte(i, 32))` | 69 compressions | xmss-reference before 2020-05-11 and implementations or vectors derived from it |
| **PRF_keygen** (SP 800-208 §5.1, §6.2) | `PRF_keygen(KEY, M) = SHA-256(toByte(4,32) ‖ KEY ‖ M)`; `sk[i] = PRF_keygen(SK_SEED, SEED ‖ ADRS_ots(layer, tree, leaf, chain=i, hash=0, kam=0))` | 134 compressions (3% of a leaf) | xmss-reference master; liboqs |

History: ETSI TC CYBER WG QSC identified a multi-target attack on the old method in public comments
on the SP 800-208 draft. David Cooper (NIST) changed xmss-reference to the PRF_keygen form in
commit 3e28db2 ("Improved key generation", 2020-04-28), merged via PR #9 on **2020-05-11**.
The `XMSS_HASH_PADDING_PRF_KEYGEN 4` constant and `prf_keygen()` live in `hash.c`, and the use is
`wots.c: expand_seed()`. Master (last commit 171ccbd, 2021-03-16) still uses it. **liboqs**
(`src/sig_stfl/xmss/external/wots.c`, vendored from xmss-reference) uses `prf_keygen` with the same
`expand_seed` logic, and its XMSS^MT keygen draws `SK_SEED ‖ SK_PRF` (64 bytes) and then
`PUB_SEED` (32 bytes) from `OQS_randombytes` (`xmss_core_fast.c`). xmss-reference's
`xmssmt_core_seed_keypair` takes a 96-byte seed `SK_SEED ‖ SK_PRF ‖ PUB_SEED`, the same
concatenation order.

SP 800-208 goes further than the formula:

- §6.2: "If more than one XMSS key pair is being created within a cryptographic module
  (*including XMSS keys that belong to a single XMSS^MT instance*), then a separate random
  S_XMSS shall be generated for each XMSS key pair."
- §8.1: modules implementing XMSS^MT "shall implement Algorithm 10' and Algorithm 12'" (§7.2.1).
  Alg. 10' also draws a fresh SK_PRF per XMSS key, and Alg. 12' uses r = 0 on upper layers
  (invisible in the signature format).
- §8.1: validation is only for **hardware** modules (FIPS 140 Level 3+) with a non-modifiable
  environment. A software library on Zen servers cannot be SP 800-208-*validated*, whatever we do.

A strict reading therefore requires a fresh random S_XMSS (and SK_PRF) per XMSS tree, i.e. per
bottom-layer tree, 2^50 of them for 60/6, created lazily and **persisted**. That breaks
determinism (§5.3), so pk/signature KATs could not be reproduced from seeds.

**Recommendation.** Implement the PRF_keygen formula with a single SK_SEED and a single SK_PRF,
exactly as xmss-reference master and liboqs do. It is the only variant with public KATs for
XMSS^MT (liboqs `tests/KATs/sig_stfl/xmss/XMSSMT-*.rsp`, xmss-reference `test/vectors.c`), it is
SP 800-208's formula, and it keeps all signer state a deterministic function of (seeds, idx).
Keep a seam: the WOTS key schedule takes a per-(layer, tree) "seed midstate" provider, so a strict
per-tree-seed mode could be added later (it would persist per-tree seeds through the state
store). Whether strict SP 800-208 §6.2 is required is an open question for the user. The old
derivation can be implemented behind a test-only feature if the vectors teammate finds pre-2020
vectors worth checking.

What matters for KAT compatibility:

1. The same derivation (PRF_keygen; ADRS with hash = 0 and kam = 0).
2. The same seed-to-field assignment: SK_SEED, then SK_PRF, then PUB_SEED. For liboqs KATs the
   three come from the KAT DRBG in that order (64 bytes, then 32). For xmss-reference vectors,
   from a 96-byte seed in the same order.
3. r = PRF(SK_PRF, toByte(idx, 32)), deterministic; the RFC algorithm.
4. The ability to sign at a given index (liboqs KATs sign at idx 0; xmss-reference
   `test/vectors.c` sets idx = 2^(h−1) on a fresh key and prints SHAKE128-truncated hashes of
   pk and signature). Our design supports this directly because caches can be built for any index.
5. **Not** the SK byte format. liboqs' `sk` field is xmss-reference's fast format (OID ‖ idx ‖
   SK_SEED ‖ SK_PRF ‖ root ‖ PUB_SEED ‖ BDS state with k = 0 ‖ cached WOTS sigs). We only need to
   parse the 4 + ceil(h/8) + 128-byte prefix to extract seeds for tests. Importing such a file
   as a live key is a state-duplication hazard and should be a deliberate, separate tool, if it
   exists at all.

Our own secret-key encoding (proposal; versioned, no index inside, see §5):

```
"XMSSMTSK" (8) | version u16 | OID u32 | SK_SEED (32) | SK_PRF (32) | PUB_SEED (32) | root (32) | key_id (32) | checksum
```

`key_id = SHA-256("xmss-mt key id v1" ‖ pk_bytes)` ties the key to its index log. The index is
**not** stored in the key file; see [design-state.md](design-state.md).
