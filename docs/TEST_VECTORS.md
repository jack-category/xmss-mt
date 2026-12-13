# XMSS^MT test vectors and interop resources

Scope: RFC 8391 XMSS^MT with SHA-256, n = 32, w = 16 (len = 67). The main
target is **XMSSMT-SHA2_60/6_256**. Also covered: XMSSMT-SHA2_20/2, 20/4,
40/2, 40/4, 40/8, 60/3 and 60/12 (all `_256`), plus single-tree
XMSS-SHA2_10_256. Each XMSS^MT layer is an XMSS tree, and the h'=10 XMSS^MT
sets share their layer-0, tree-0 subtree with XMSS-SHA2_10_256.

| file | contents |
|---|---|
| `tests/vectors/` | the vectors (JSON). `README.md` documents the schema and `PROVENANCE.md` the sources and commands |
| `tools/ref-harness/` | the C harness around xmss-reference that generated them, and the cross-check scripts |
| this document | the survey, the cross-validation results, a suggested order of use, interop ideas, and gaps |

## 1. Summary

* **No official vectors exist for XMSS or XMSS^MT.** RFC 8391 has none,
  NIST SP 800-208 has none, and NIST ACVP covers LMS but not XMSS. Every
  public keygen/sign vector for the SHA-256 sets traces back to the XMSS
  reference implementation (`xmss-reference`) or a port of it. There's one
  exception: Bouncy Castle's legacy vectors use a different key derivation.
* **The WOTS+ key derivation decides whether keygen/sign vectors match.**
  RFC 8391 leaves it to the implementation. `xmss-reference` uses the NIST
  SP 800-208 `PRF_keygen` construction (section 3). We follow it, as do
  liboqs, wolfSSL, Botan 3 (by default), openHiTLS, go-xmssmt ≥ 1.4.0 and
  the RustCrypto `xmss` crate. Bouncy Castle ≤ 1.87 and Botan 2 use the
  older construction. Their signatures still verify against ours, but keygen
  and signing from the same seeds produce different keys and signatures.
* **We generated 9 parameter sets from xmss-reference `171ccbd`.** The
  vectors cover hash primitives, WOTS+, L-tree, a full height-10 subtree,
  public keys, and **150 signatures** at boundary and random indices,
  including 2^h − 1. There are also 51 negative cases (plus 3 positive
  controls). The total is 5.5 MB; the largest file is 1.1 MB.
* **All external sources we could check agree with the reference.** That
  covers liboqs, Bouncy Castle's bc-test-data, Botan, the unmerged Botan
  XMSS^MT PR, openHiTLS, the reference's own `test/vectors.c`, and the
  reference BDS core. Section 5 has the numbers.
* **Reference bug at the last index.** `xmssmt_core_sign()` wipes the key
  *before* signing when `idx = 2^h − 1` (pinned commit, both cores). It
  returns 0 with a signature that doesn't verify. The vendored copy in
  liboqs has the same code pattern; we found that by reading the code and
  didn't run it. Our 2^h − 1 vectors were made with a harness workaround and
  verified by the reference verifier.

## 2. Survey

Variant **(a)** is SP 800-208 `PRF_keygen`:
`sk[i] = SHA-256(toByte(4,32) || SK_SEED || PUB_SEED || ADRS)`.
Variant **(b)** is the legacy derivation: a per-leaf
`seed = PRF(SK_SEED, ADRS[chain=hash=kam=0])`, then
`sk[i] = PRF(seed, toByte(i,32))`. "Cross-checked" means checked here
against the reference harness (section 5).

| source | pinned version | coverage | 60/6? | WOTS sk | format | license | cross-checked |
|---|---|---|---|---|---|---|---|
| RFC 8391 | RFC + 13 errata | no vectors. Reference code only | – | unspecified | – | – | – |
| NIST SP 800-208 | Oct 2020 | no vectors. Defines `PRF_keygen` and the approved sets | – | (a) | – | – | – |
| **xmss-reference** | [`171ccbd`](https://github.com/XMSS/xmss-reference/tree/171ccbd26f098542a67eb5d2b128281c80bd71a6) (2021-03-16, latest) | full implementation (plain core and BDS core). `test/vectors.c` prints only SHAKE128-truncated digests: WOTS+, XMSS-SHA2_10_256 at idx 2^9, XMSSMT-SHA2_20/4_256 at idx 2^19 | impl. only | (a) since `3e28db2` | C | CC0-1.0 | it *is* the oracle. Its digests match |
| **liboqs** | [0.17.0 `53cad90`](https://github.com/open-quantum-safe/liboqs/tree/53cad902c0e2b9104de2497c0cf2c86d1f6a2b83/tests/KATs/sig_stfl/xmss) | `tests/KATs/sig_stfl/xmss/*.rsp`: every XMSSMT-SHA2_*_256 set plus the XMSS sets. One key pair per set (pk, and an sk that contains the seeds) and one signature at idx 0 with a 33-byte message | **yes** (idx 0) | (a), vendored reference BDS core | NIST-style `.rsp` | MIT | **yes**, all 9 sets |
| Bouncy Castle bc-java | [r1rv87 `dd1e61c`](https://github.com/bcgit/bc-java/tree/dd1e61c26066d0793d3f348bf6b4d9b73b701e77/core/src/test/java/org/bouncycastle/crypto/signers/xmss) | all-zero-seed KATs. XMSSMT-SHA2_20/4_256 keygen. Sign KATs only for non-standard shapes (20/10, 6/2, 4/2, 10/5). XMSS-SHA2_10_256 keygen and sign. Randomised and negative tests | no (provider supports it) | **(b)** through 1.87. Unreleased main moved new keys to (a) on 2026-12-04 | Java | MIT | no (different derivation) |
| bc-test-data | [`98c6f7d`](https://github.com/bcgit/bc-test-data/tree/98c6f7db2a783737c5a509aff87e25a04a0e0650/pqc/crypto/xmss) | `reference/xmss_kat.txt`, written by xmss-reference `171ccbd`: seeds 00..5f, keygen plus signatures at idx 0, 1, 2. Sets XMSS-SHA2_10_256 and **XMSSMT-SHA2_20/2_256** (and other hashes). `legacy-keys/`: BC 1.84–1.87 keys and signatures (variant b) | no | (a) (`reference/`), (b) (`legacy-keys/`) | text | no license file | **yes** (`reference/`) |
| Botan | [3.14.1 `01af88c`](https://github.com/randombit/botan/tree/01af88c039fcfaedc418b1af4d6d3a139674e591/src/tests/data/pubkey) | **XMSS only**. `xmss_keygen_reference.vec` (h=10 sets), `xmss_sig.vec` (idx 0, both variants), `xmss_verify.vec` (21 sets), `xmss_invalid.vec` (336 cases). `WOTS_Derivation_Method {Botan2x, NIST_SP800_208}` | no | (a) default, (b) legacy | `.vec` | BSD-2 | **yes** (SHA2_10/16/20_256) |
| Botan PR #5358 "XMSS^MT" | [`04fcedf8`](https://github.com/randombit/botan/pull/5358) (unmerged; pin by copying) | `xmssmt_{keygen,sig,verify,invalid}.vec`, made with xmss-reference. Sets 20/2, 20/4, 40/4, 40/8, **60/6** and 60/12 (`_256`, plus 192/512/SHAKE variants). No 40/2 or 60/3. 3 fresh keys per set, idx 0. 5 invalid cases (20/2) | **yes** (idx 0) | (a) | `.vec` | BSD-2 | **yes** |
| wolfSSL | [v5.9.4 `3c5eead`](https://github.com/wolfSSL/wolfssl/tree/3c5eead44904df64e6a5a1f4ebdce377d35a849a) | native XMSS/XMSS^MT, all SHA-2 sets including 60/6. `wolfcrypt/test/test.c` has one KAT: XMSS-SHA2_10_256 verify (idx 5) with bit-flip negatives. The other tests are round trips | impl. only | (a) | C arrays | GPLv3 / commercial | no |
| NIST ACVP / ACVTS | ACVP-Server v1.1.0.44 | **LMS only.** No XMSS or XMSS^MT. Community draft usnistgov/ACVP#1636 (single-tree XMSS only, open). NIST says XMSS is "being developed" (ACVP#1625) | – | – | – | – | – |
| openHiTLS | [0.3.3 `dd08164`](https://github.com/openHiTLS/openHiTLS/blob/dd08164cb161b3d1ba7253f96db40e726ed921ce/testcode/sdv/testcase/crypto/xmss/test_suite_sdv_eal_xmss.data) | XMSS-SHA2_10_256 and **XMSSMT-SHA2_20/2_256**: keygen from a 96-byte seed, sign at idx 0, an expired-key sign at idx 2^h, verify (valid, bad length, root mismatch) | no | (a) | `.data` | Mulan PSL v2 | **yes** |
| go-xmssmt | [v1.6.2 `2c111cf`](https://github.com/bwesterb/go-xmssmt/tree/2c111cff0300867ce89cc882449f15cfc4b4dc76) | Go implementation of every set including 60/6. Tests embed xmss-reference `test/vectors.c` digests (20/4 is the only target set) | impl. only | (a) since v1.4.0 (`06de848`). v1.0–1.3 use (b) | Go | MIT | digests match (via `test/vectors.c`) |
| RFC 9802 | – | X.509 certificates self-signed with XMSS-SHA2_10_256 and XMSSMT-SHA2_20/2_256 (idx 0) | no | n/a (verify only) | PEM | IETF | no |
| Rust crates | crates.io, Dec 2026 | `xmss` 0.1.0-pre.0 (RustCrypto; port of xmss-reference, every set including 60/6, `from_seed`, Apache-2.0/MIT). `pq-xmss` 0.2.0 (same lineage). `oqs-native-xmss` 0.16.0 (port of the liboqs code). `oxicrypt-xmss` (XMSS verify only). `ic-xmss` (AGPL-3.0, avoid). `oqs`/`oqs-sys` 0.11 **do not** expose stateful signatures | via `xmss`, `pq-xmss` | (a) | Rust | various | no |
| others | – | OpenSSL: no XMSS (LMS verify since 3.6). Crypto++, pqm4, OpenJDK: none. QRL `qrllib`: XMSS, but non-RFC encoding and derivation. AidosKuneen/xmss (Go, (b)) has a 40/4 vector with idx > 2^32 | – | – | – | – | no |

**RFC 8391 errata.** There are 13 (5572, 5573, 6024, 6352, 6821, 7412, 7420,
7900, 8382, 8383, 8396, 8424, 8534). They fix pseudocode argument order
(ltree, WOTS_genPK, WOTS_sign, WOTS_pkFromSig), text about the checksum
bound and security levels, the base_w `bits` update (same behaviour) and the
XDR syntax. 8424 (OID in the private key) and 8534 (w and n generality) are
"held for document update". None of them changes the XMSS^MT index
encoding (ceil(h/8) bytes), `H_msg` (`toByte(idx, n)` in the key), the
address layout, or the signature layout.

**SP 800-208 notes.**

* Approved SHA-256/n=32 sets: XMSS-SHA2_{10,16,20}_256 and the eight
  XMSSMT-SHA2_*_256 sets above. SHA-512 and SHAKE128 aren't approved.
* SP 800-208 adds SHA-256/192 sets and SHAKE256/256 and SHAKE256/192 sets.
  The 192-bit sets use a 4-byte `toByte(x,4)` padding prefix.
* It mandates (a).
* It restricts key generation and signing to FIPS 140 Level 3 hardware.
* Per the survey, it describes separate per-tree seeds for XMSS^MT. We
  haven't checked this against the text. Verifiers can't see it, and every
  implementation surveyed uses one `SK_SEED` for all layers, as our vectors
  do.

## 3. The reference oracle and the SK-derivation finding

**Pinned commit:** `171ccbd26f098542a67eb5d2b128281c80bd71a6`, the tip of
`master` from 2021-03-16. `tools/ref-harness/fetch-xmss-reference.sh`
clones it.

**Derivation.** `wots.c:expand_seed()` computes:

```
for i in 0..len:  ADRS = OTS address (layer, tree, type=0, ots=leaf, chain=i, hash=0, keyAndMask=0)
                  sk[i] = prf_keygen(SK_SEED, PUB_SEED || ADRS)
prf_keygen(K, M) = SHA-256(toByte(4, 32) || K || M)       // hash.c, XMSS_HASH_PADDING_PRF_KEYGEN = 4
```

This is SP 800-208 `PRF_keygen` (variant a). It was introduced by commit
**`3e28db2`**, "Improved key generation" (David Cooper, NIST, 2020-04-28,
merged as PR #9 / `965edf2`). That commit message explains it as the fix for
the multi-target attack that ETSI raised in public comments on the SP
800-208 draft.

Before `3e28db2`, `xmss_commons.c:get_seed()` computed
`seed = PRF(SK_SEED, ADRS with chain=hash=keyAndMask=0)` and `expand_seed`
then computed `sk[i] = PRF(seed, toByte(i, 32))` (variant b). The KATs of
liboqs 0.17.0, Botan 3.14.1 (NIST mode), Botan PR #5358, openHiTLS 0.3.3
and bc-test-data `reference/` all match the post-`3e28db2` behaviour (we
regenerated them; section 5). wolfSSL, go-xmssmt ≥ 1.4.0 and the RustCrypto
`xmss` crate use the same construction according to the survey's reading
of their code.

Other reference facts worth knowing:

* `SK_SEED`, `SK_PRF` and `PUB_SEED` are read from a 3n-byte seed in that
  order (`xmssmt_core_seed_keypair`). This is the order used by liboqs,
  Botan, BC and openHiTLS.
* One `SK_SEED` is used for every layer and tree. Subtrees are separated
  only by the address (layer and 64-bit tree index).
* `R = PRF(SK_PRF, toByte(idx, 32))`. `H_msg` is
  `SHA-256(toByte(2,32) || R || root || toByte(idx, 32) || M)`, where `root`
  is the top-tree root.
* `set_type()` doesn't zero the other address words. The reference keeps a
  separate address array per type, so nothing leaks between types. An
  implementation that reuses one ADRS buffer must clear words 4–7 itself
  when it changes type.
* **Bug: last index.** At `idx == 2^h − 1`, `xmssmt_core_sign()` in both
  `xmss_core.c` and `xmss_core_fast.c` (commits `f56dc0e` and `171ccbd`)
  zeroes `SK_SEED`, `SK_PRF`, `root` and `PUB_SEED` and sets the index
  bytes to `ff..ff` *before* it computes the signature. It returns 0, but
  the signature doesn't verify. The plain core writes an all-`ff` index
  field. The BDS core writes the right index but signs with the zeroed
  seeds. We confirmed both for XMSS-SHA2_10_256, with
  `xmss-ref-harness sign-raw` (plain core, index field `ffffffff`) and
  `fastcore-seq` (BDS core, index field `000003ff`). RFC 8391 allows 2^h
  signatures (indices 0 .. 2^h − 1).
  * The harness signs the last index with a params copy that has
    `full_height + 1`; that field is used only by the exhaustion check.
  * The resulting vectors were verified by the unmodified reference
    verifier, and matched `sign-batch` byte-for-byte for 20/4 and 60/6.
  * liboqs vendors the same check-then-wipe sequence and reports
    `sigs_total = 2^h − 1`. We found this by reading the code; we didn't
    run it.
* **The "exhausted" state doesn't fit for h = 40.** After any signature the
  reference stores `idx + 1` in the `index_bytes`-byte sk field. After the
  last index that is 2^h:
  * For h = 20 and 60 (3 and 8 bytes) and for XMSS (4 bytes), 2^h fits.
    The next call sees `idx > 2^h − 1` and returns −2.
  * For the 40/x sets, `index_bytes` is 5, so 2^40 wraps to **0**. The
    reference's all-`ff` "wiped" marker (2^40 − 1) is also a valid index.
  * `sign-raw` on 40/8 at 2^40 − 1 leaves an sk with index `0000000000` and
    zeroed seeds. By code reading, every later call then "signs" with zero
    seeds and never returns −2. The real seeds are already gone, so this
    doesn't leak the key. But a key state that is just the sk's index field
    can't express "exhausted" for h = 40. Our implementation needs a wider
    counter or a separate flag.
  * The harness's own check had to allow for the wrap.

**Cost.** The reference's plain core recomputes every layer's subtree on
every signature. That takes about 0.9 CPU-seconds per h'=10 subtree, so
about 5.5 s per 60/6 signature, and about 15 CPU-minutes per h'=20 subtree.
For the h'=20 sets (40/2, 60/3), the harness's `sign-batch` builds each
needed subtree once (in parallel, from reference primitives) and verifies
every result with the reference verifier.

## 4. Vector files

`tests/vectors/README.md` documents the schema. The sizes below are
approximate.

| file | what it covers | use for |
|---|---|---|
| `primitives.json` (23 KB) | `PRF` (R values, key/bitmask derivation), `PRF_keygen`, tweaked `F` and `H` with explicit addresses of all 3 types (including 64-bit tree indices and the reference's non-canonical test address), and their derived key, bitmask and masked input. `H_msg` with message lengths 0–1000 around SHA-256 block boundaries, and idx up to 2^60 − 1 | ADRS serialisation, `toByte`, the hash domain separators, the mask XOR order, `H_msg` key layout |
| `wots.json` (126 KB) | 6 WOTS+ cases: secret key (all 67 PRF_keygen outputs), pk, chain lengths (base-w + checksum), signature, pk-from-sig, L-tree rows and leaf. Includes all-zero and all-ff messages (checksum extremes), a tree address > 32 bits, and the reference `test/vectors.c` inputs | WOTS+ derivation, chains, checksum, L-tree odd-node handling |
| `subtree_h10.json` (153 KB) | every node (2047) of XMSSMT-SHA2_60/6_256 layer 0, tree 0 (equal to the XMSS-SHA2_10_256 tree). Auth paths for leaves 0, 1, 2, 511, 512, 1022, 1023. Roots of 8 other subtrees (other layers, 64-bit tree indices, h'=5) | treehash, node addressing, auth paths |
| `keygen.json` (11 KB) | pk (and reference sk layout) for all 9 sets from the default seeds | top-tree address (layer d−1), OID and pk encoding |
| `sig_<set>.json` (9 files, 0.07–1.1 MB) | 150 signatures (see the table in `tests/vectors/README.md`), each with a verification **trace**: R, message digest, and per layer the tree/leaf split, WOTS message, leaf and root | signing and verification, idx encoding (3, 5 and 8 bytes), layer and tree boundaries, the last index, message lengths |
| `negative.json` (0.8 MB) | 51 cases that must be rejected: 17 each for 20/2 and 60/6, 16 for XMSS-10, and a 20/2 pk presented as 20/4 (OID mismatch). Plus 3 positive controls | verifier hardening |
| `liboqs_kats_crosschecked.json` (0.2 MB) | the 9 liboqs KATs (random seeds, idx 0, 33-byte message), all cross-checked | a second, random-seed key for each set |

Signature indices for **60/6** (h' = 10):

* 0, 1, 2
* 2^10 − 1, 2^10, 2^10 + 1
* 2^(10k) − 1 and 2^(10k) for k = 2..5 (the layer-1 to layer-4 tree boundaries)
* 2^59 (the index `test/vectors.c` uses), 2^60 − 2, and 2^60 − 1 (the last index)
* 3 pseudo-random 60-bit indices
* index 0 and one random index with messages of 0, 1, 33 and 1000 bytes (32 bytes is the default)

The other h' ≤ 10 sets use the same pattern with k ∈ {2, d−1}. 40/2 and
60/3 (h' = 20) are limited to indices that need few distinct subtrees:

* 40/2: 0, 1, 2^20 − 1, 2^20, 2^20 + 1, 2^40 − 1 (4 subtrees)
* 60/3: 0, 1, 2^20, 2^40, 2^60 − 1 (8 subtrees)
* both: the message-length variants at index 0

## 5. Cross-validation results

The harness performs these internal checks and aborts on any mismatch:

* recorded L-tree rows and tree levels against the reference `l_tree` and
  `treehash`;
* node-table auth paths against reference `treehash`;
* traced verification against `xmssmt_core_sign_open`;
* every generated signature against the reference verifier.

External checks (`tools/ref-harness/crosscheck.py`). No discrepancies
were found.

| source | what was checked | result |
|---|---|---|
| **liboqs 0.17.0** KATs, 9 sets (all 8 XMSSMT-SHA2_*_256 plus XMSS-SHA2_10_256) | <ul><li>sk/pk consistency (OID, root, PUB_SEED, idx 0)</li><li>reference verifies `sm`</li><li>reference keygen from the sk seeds reproduces `pk`</li><li>reference signer reproduces `sm` byte-for-byte</li></ul> | **9/9 OK**. The signer check covers 7 sets; for 40/2 and 60/3 only the pk was regenerated (h'=20) and the signature was verified. `max = 2^h − 1` in every file (liboqs counts 2^h − 1 signatures) |
| xmss-reference `test/vectors.c` (unmodified build) | SHAKE128-10 digests of WOTS+ (pk, sig, leaf), XMSS-SHA2_10_256 (pk, sig at 2^9) and XMSSMT-SHA2_20/4_256 (pk, sig at 2^19), recomputed from harness output | 3/3 OK. go-xmssmt v1.6.2 `api_test.go` and `wots_test.go` embed the same digests |
| bc-test-data `reference/xmss_kat.txt` | XMSS-SHA2_10_256 and XMSSMT-SHA2_20/2_256: keygen pk, and sig0–2 (idx 0, 1, 2) verified and regenerated | 14/14 OK. 20/2 pk = ours (same seeds) |
| Botan 3.14.1 | <ul><li>XMSS-SHA2_10_256 keygen</li><li>`xmss_sig.vec`: 3 NIST-mode entries verified, with pk and signature regenerated; 3 **legacy (Botan2x, variant b)** entries verified only</li><li>`xmss_verify.vec` for SHA2_10, 16 and 20 _256</li><li>`xmss_invalid.vec`: 84 cases (28 per set) rejected</li></ul> | 106/106 OK |
| Botan PR #5358 (`04fcedf8`) | 20/2, 20/4, 40/4, 40/8, **60/6** and 60/12 `_256`: keygen pk; 3 signatures per set verified, with pk and signature regenerated byte-for-byte; `xmssmt_verify.vec`; 5 invalid cases (20/2) rejected | 83/83 OK (60/6: 13/13) |
| openHiTLS 0.3.3 | XMSS-SHA2_10_256 and XMSSMT-SHA2_20/2_256: keygen, sign at idx 0 regenerated, verify (valid, short signature, root mismatch). Its expired-key case is idx 2^h | 12/12 OK |
| reference BDS core (`fastcore-seq`) | BDS keygen and consecutive signing from idx 0, compared with our plain-core vectors at the indices both have. Sets: XMSS-10 (all 1024 indices), 20/4, 40/8 and 60/12 (idx 0..33, crossing the 2^5 boundary), 20/2 and 60/6 (idx 0..2) | pk identical for all 6 sets. Every shared index identical: XMSS-10 0, 1, 2, 168, 512, 991, 1022; h'=5 sets 0, 1, 2, 31, 32, 33; 20/2 and 60/6 0, 1, 2. The one difference is **XMSS-10 idx 1023**: the BDS core's signature (index field `000003ff`) doesn't verify, which is the last-index bug; ours does |
| `sign-batch` vs the reference signer | byte-for-byte, including idx 2^h − 1: 20/4 at 8 indices, 60/6 at 4 indices (0, 1025, 2^59 + 12833, 2^60 − 1) | all identical |
| node-table keygen vs reference keygen (h' = 20) | 40/2 top-tree root from `keygen --parallel` against single-threaded `xmssmt_core_seed_keypair` | identical root `9236e64f…a9f3` (the reference took 906 CPU-s) |
| independent Python (`check_vectors.py`) | every vector file, recomputed or verified from the RFC equations without the C code: primitives; WOTS+ (sk, pk, sig, L-tree rows); the subtree (4 leaves from scratch, every level, auth paths); the keygen root identities; every signature with its trace and R; the negative cases; the liboqs KATs | **264/264 OK**: 37 primitive values, 6 WOTS+ cases, 8 subtree checks, 150 signatures, 54 negative/control cases and 9 liboqs KATs, in 2.5 s |

## 6. Recommended order while building bottom-up

1. **Encodings.**
   * Get `toByte` and the 32-byte ADRS serialisation right: 8 big-endian
     u32 words, with the 64-bit tree index split over words 1 and 2.
     `primitives.json` lists `addr.words` and `addr.bytes` for every
     address.
   * Implement `base_w` and the checksum shift (`csum << 4` for
     w = 16, len_2 = 3) against `wots.json` `chain_lengths`.
2. **Hash primitives** (`primitives.json`), in this order:
   * `PRF`;
   * `PRF_keygen`;
   * key and bitmask derivation;
   * raw `F` and `H` (check `out = SHA-256(toByte(t,32) || key || masked_m)`);
   * tweaked `F` and `H`;
   * `H_msg`.

   The `h_msg` lengths around 55/56, 63/64 and 119/120 bytes exercise
   SHA-256 padding with the 128-byte prefix. That matters if you write a
   batched or multi-buffer SHA-256.
3. **WOTS+** (`wots.json`):
   * secret-key expansion (compare all 67 `sk` values first; this is where
     a variant-(b) mistake shows up);
   * pk;
   * sign;
   * pk-from-sig.
4. **L-tree and leaf** (`wots.json` `ltree_rows` and `leaf`). Row lengths
   67→34→17→9→5→3→2→1. The odd last node is carried up without hashing,
   and the L-tree address's height and index words are reset per level.
5. **Subtree** (`subtree_h10.json`): leaves, then each level, then the root,
   then the auth paths. Then `roots[]` for other layer/tree addresses: a
   tree index above 2^32, and 2^50 − 1 for 60/6 layer 0.
6. **Single-tree XMSS** (`keygen.json` XMSS-SHA2_10_256, whose root equals
   the subtree root, and `sig_xmss_sha2_10_256.json`). This is the smallest
   end-to-end test, with a 4-byte idx.
7. **XMSS^MT public keys** (`keygen.json`). The top tree is layer d−1,
   tree 0. 20/2's pk root equals 60/6's layer 1 / tree 0 root in
   `subtree_h10.json` `roots`, which is a useful sanity check.
8. **XMSS^MT signatures**, 60/6 first, at idx 0, 1, 2.
   * When a signature doesn't match, diff `trace.layers[k]` to find the
     first wrong layer.
   * Then use `trace.msg_digest`, `leaf_node` and `root` to tell an H_msg,
     WOTS, L-tree or auth-path problem apart.
9. **Boundary indices**: 2^h' ± 1, 2^(k h') − 1 and 2^(k h'), random
   60-bit indices, 2^h − 2 and 2^h − 1. These test the idx split, the
   64-bit tree address, and an 8-byte idx with the top 4 bits clear. Then
   the message-length variants.
10. **Other parameter sets**: 20/4, 40/8 and 60/12 (h' = 5), 20/2 and 40/4
    (h' = 10), then 40/2 and 60/3 (h' = 20; idx 2^20 and 2^40 boundaries).
    They exercise index_bytes = 3, 5 and 8 and the d/h' generality.
11. **Verifier hardening** with `negative.json`.
12. **Random-seed keys** with `liboqs_kats_crosschecked.json`. If you build
    a BDS or fractal traversal, also check consecutive-index signing
    against the vectors (see `fastcore-seq` and section 7).

## 7. Interop and differential testing ideas

* **The reference as a verify-only CLI in CI.** Build
  `tools/ref-harness` (fetch script plus `make`), then run
  `xmss-ref-harness verify --param XMSSMT-SHA2_60/6_256 --pk @pk.bin --msg @m.bin --sig @sig.bin`.
  It exits 0 if the signature is valid and 1 if not. A Rust integration
  test (or a `cargo xtask`) can:
  1. generate K random (seed, idx, msg) triples;
  2. sign with our implementation;
  3. write the files;
  4. assert that the reference accepts them;
  5. flip a random bit and assert that both implementations reject it.

  Verification is cheap: a few ms for 60/6.
* **Differential signing against the reference.** For random seeds,
  indices (60-bit for 60/6) and messages (0–4 KiB), compare our signature
  byte-for-byte with `xmss-ref-harness sign --seed S --root R --idx I --msg M`.
  * Each reference 60/6 signature costs about 5.5 CPU-seconds, so batch the
    calls.
  * `sign-batch` amortises subtrees when many indices share upper layers.
    For example, 2^10 consecutive indices need only d + 1 subtrees.
  * Use `--seed` to cover random seeds. `keygen` gives the root, which you
    pass as `--root` to avoid recomputing it.
* **Our verifier on reference signatures.** This is the reverse direction.
  Feed reference-produced signatures, including the h'=20 sets, to our
  verifier.
* **Stateful and traversal testing.** If we implement BDS or another
  traversal:
  * sign consecutive indices across the 2^10 and 2^20 boundaries and
    compare with the stateless recompute path (as openHiTLS's
    `BDS_SIGN_COMPARE` tests do);
  * compare with `fastcore-seq` (the reference BDS core) for the first
    indices.

  Exhaustion behaviour isn't standardised. Test that idx 2^h − 1 signs
  correctly, and that the key refuses to sign afterwards.
* **Cross-derivation verification.** Botan's `xmss_sig.vec` "legacy"
  entries and bc-test-data `legacy-keys/` are variant-(b) keys. Our
  verifier must accept them (only `xmss_sig.vec` was checked here). Our
  keygen won't reproduce them, by design.
* **Other implementations as differential oracles.**
  * `xmss` (RustCrypto) or `pq-xmss` could be dev-dependencies for
    in-process differential tests. They share the reference's lineage, so
    they aren't independent.
  * go-xmssmt (`NewContextFromName("XMSSMT-SHA2_60/6_256")`,
    `ctx.Derive(...)`) is an independent re-implementation with the same
    derivation. It's useful because it isn't a C port.
  * Botan PR #5358, once merged, adds XMSS^MT in C++.
* **SHA-256 implementation differential.** If we add batched or
  multi-buffer SHA-256, fuzz it against a scalar SHA-256. The `h_msg`
  padding-boundary vectors catch the classic mistakes.

## 8. What isn't covered anywhere

* **No independent, official KATs.** There are no RFC, NIST or ACVP vectors
  for XMSS^MT. All variant-(a) keygen/sign vectors come from xmss-reference
  or ports of it (liboqs, Botan PR, bc-test-data, ours). A spec ambiguity
  that the reference resolved one way couldn't be detected by them.
  openHiTLS, wolfSSL and go-xmssmt are separate code bases that agree with
  the reference on the sets they cover (20/2 and XMSS-10 for openHiTLS).
* **No external vectors beyond index 0 for the large sets.**
  * liboqs and the Botan PR sign only at idx 0. bc-test-data covers idx 0–2.
  * Ours are the only vectors at high and boundary indices for 60/6, and
    there are none from another implementation.
  * Nobody publishes 40/2 or 60/3 signatures except liboqs (idx 0) and us
    (6 and 5 indices). The h'=20 cost puts people off.
* **Last index 2^h − 1.** Only our vectors cover it, and the reference
  signer itself can't produce it (bug above). There are no vectors or
  agreed semantics for the state after exhaustion. For h = 40, a 5-byte
  index can't even represent it (section 3).
* **Secret-key format and state.** RFC 8391 doesn't standardise them, so
  no interop vectors exist. Each library has its own: the reference
  (index ‖ SK_SEED ‖ SK_PRF ‖ root ‖ PUB_SEED [+ BDS state]), Botan
  (root ‖ PUB_SEED ‖ idx ‖ SK_PRF ‖ SK_SEED [‖ method]), and BC (ASN.1).
* **Negative vectors for XMSS^MT** exist only for 20/2 in the Botan PR (5
  cases). Ours add 60/6, 20/2 and XMSS-10. There are none for exhaustion or
  out-of-range index semantics beyond "verification fails".
* **Per-tree seeds as described by SP 800-208** for distributed XMSS^MT key
  generation. No implementation does it and no vectors exist.
* **Not in scope here:** the SHA-256/192, SHAKE256 and SHA-512 variants
  (liboqs, Botan and bc-test-data have some), and the XDR/ASN.1 encodings
  (RFC 9802 certificates).
