# Provenance of `tests/vectors/`

## Generator

* **XMSS reference implementation** (https://github.com/XMSS/xmss-reference)
  * commit `171ccbd26f098542a67eb5d2b128281c80bd71a6` (2021-03-16, tip of `master`)
  * license: CC0-1.0
  * uses NIST SP 800-208 `PRF_keygen` WOTS+ key derivation (since `3e28db2`)
* **Harness**: `tools/ref-harness/harness.c` (this repository). It compiles
  the unmodified reference sources and links OpenSSL `libcrypto` for
  SHA-256. Built with gcc 15.2.0, `-O3`, OpenSSL 3.5.5, on Linux
  x86-64 (Zen 4).
* The generated data in this directory is ours. It may be used under the
  same terms as the repository. The data from external sources is listed
  under "External inputs" below.

## Commands

```sh
cd tools/ref-harness
./fetch-xmss-reference.sh $REF                       # clones 171ccbd into $REF
make XMSS_REF=$REF BUILD=$B                          # xmss-ref-harness, upstream-vectors, fastcore-seq
taskset -c 8-15 nice -n 19 python3 -I gen_vectors.py --harness $B/xmss-ref-harness \
    --out ../../tests/vectors --cache $CACHE --jobs 8
```

`gen_vectors.py` writes `primitives.json`, `wots.json`, `subtree_h10.json`,
`keygen.json`, `sig_*.json` and `negative.json`. Each signature file
records the exact harness command in `generation.command`.

The harness commands behind each file:

* **h' ≤ 10 sets:** one call per (index, message) of
  `xmss-ref-harness sign --param P --root <root> --idx I --msg M`. This is
  the reference signer `xmssmt_core_sign` (`xmss_core.c`) with the index
  written into the secret key.
* **h' = 20 sets (40/2, 60/3):** `xmss-ref-harness sign-batch --param P --root <root> --idx-list ... --msg ...`.
  It uses reference `prf`, `hash_message` and `wots_sign`, plus auth paths
  from a node table built with reference `gen_leaf_wots` and `thash_h`.
  This path was shown byte-identical to the reference signer on 20/4 and
  60/6, including index 2^h − 1.
* **Keys:** `xmss-ref-harness keygen --param P`, which is reference
  `xmssmt_core_seed_keypair`. For 40/2 and 60/3, `keygen --parallel`
  computes the same root from the node table. The 40/2 root was also
  recomputed single-threaded by the reference keygen.
* **Every signature** passed the unmodified reference verifier
  (`xmssmt_core_sign_open`). Every negative case was rejected by it.
  Wrong-length signatures are rejected by the harness before it calls the
  reference.
* **Index 2^h − 1** is signed with `full_height + 1` passed to the
  reference signer (its exhaustion check would otherwise wipe the key
  before signing; see `docs/TEST_VECTORS.md` section 3).

Seeds and messages:

* Default seeds: `SK_SEED = 00..1f`, `SK_PRF = 20..3f`, `PUB_SEED = 40..5f`.
* Messages: `msg_L = SHAKE128("xmss-mt-vectors msg " || decimal(L))`,
  truncated to L bytes.
* Pseudo-random indices:
  `int.from_bytes(SHAKE128("xmss-mt-vectors idx <set> <k>")[:8], "big") mod 2^h`.

## External inputs

`liboqs_kats_crosschecked.json` contains data copied from the
**liboqs** KAT files.

* Source: https://github.com/open-quantum-safe/liboqs, tag `0.17.0`, commit
  `53cad902c0e2b9104de2497c0cf2c86d1f6a2b83`, directory
  `tests/KATs/sig_stfl/xmss/`. The files are unchanged since 2024-06-25
  (`51ddd33c`).
* License: MIT, Copyright (c) 2016-2024 Open Quantum Safe project, with
  the liboqs MIT notice. The XMSS code in liboqs derives from
  xmss-reference (CC0).
* Fields taken: the SK_SEED / SK_PRF / PUB_SEED parts of `sk`, `pk`, `msg`
  and `sm` for the 9 SHA-256 / n=32 parameter sets.
* Each file's SHA-256 is recorded per entry in `source_sha256`.
* Commands:

  ```sh
  ./fetch-liboqs-kats.sh $OQS
  taskset -c 8-15 nice -n 19 $B/upstream-vectors > $UP
  taskset -c 8-15 nice -n 19 python3 -I crosscheck.py --harness $B/xmss-ref-harness --cache $CACHE \
      --liboqs-kats $OQS/tests/KATs/sig_stfl/xmss --upstream-output $UP \
      --fastcore $B/fastcore-seq --vectors-dir ../../tests/vectors \
      --summary summary.json --vectors-out ../../tests/vectors/liboqs_kats_crosschecked.json
  ```

## External sources cross-checked but not copied

These were downloaded at the pinned commits and checked with `crosscheck.py`.
None of their data is included here.

| source | URL @ commit | files (SHA-256) | license |
|---|---|---|---|
| bc-test-data | https://github.com/bcgit/bc-test-data @ `98c6f7db2a783737c5a509aff87e25a04a0e0650` | `pqc/crypto/xmss/reference/xmss_kat.txt` (`d2bb9a15…22ad`) | no license file |
| Botan 3.14.1 | https://github.com/randombit/botan @ `01af88c039fcfaedc418b1af4d6d3a139674e591` | `src/tests/data/pubkey/xmss_keygen_reference.vec` (`10f0ef36…4c2b`), `xmss_sig.vec` (`65b0fc5f…3481`), `xmss_verify.vec` (`511f78f0…ceff`), `xmss_invalid.vec` (`60e22f66…0d8c`) | BSD-2-Clause |
| Botan PR #5358 (unmerged) | https://github.com/randombit/botan/pull/5358 @ `04fcedf8c12f738a353a6c9bf10f81eaaff7fb93` | `src/tests/data/pubkey/xmssmt_keygen.vec` (`8ee1e14c…e980`), `xmssmt_sig.vec` (`6fe2a426…eb00`), `xmssmt_verify.vec` (`8552ec0a…1374`), `xmssmt_invalid.vec` (`15bc9707…ed09`) | BSD-2-Clause |
| openHiTLS 0.3.3 | https://github.com/openHiTLS/openHiTLS @ `dd08164cb161b3d1ba7253f96db40e726ed921ce` | `testcode/sdv/testcase/crypto/xmss/test_suite_sdv_eal_xmss.data` (`23d30266…e537`) | Mulan PSL v2 |
| xmss-reference `test/vectors.c` | the generator commit above | its stdout (SHAKE128-truncated digests) | CC0-1.0 |

Full hashes:

```
d2bb9a15c6ae86634fb426e2ebcab87ec0dfcc564881c58335c4c4d37ea122ad  bc-test-data/pqc/crypto/xmss/reference/xmss_kat.txt
10f0ef36d045f9fd65a73192f33f85f39fb4ec193cfcf0744f5ce12cffc24c2b  botan-3.14.1/xmss_keygen_reference.vec
65b0fc5f5a1710a7cd23fed47b6f77dcdc7af714f6396d78ebfd30ceb4cc3481  botan-3.14.1/xmss_sig.vec
511f78f0fa0faf6b8c908ddacfd2ac7427dbf9e14f040765c18bbf540d57ceff  botan-3.14.1/xmss_verify.vec
60e22f66ccc2d264754fa1bdaf2396e184390ae92d4d2f75bff9eb512a590d8c  botan-3.14.1/xmss_invalid.vec
8ee1e14c9d5a546c3b28345690cf619cca1571fd8ccc7995ddb803767975e980  botan-pr5358/xmssmt_keygen.vec
6fe2a42612338cb7ab4433a83710e93769cf507b2f69eec7a1f817ecf43beb00  botan-pr5358/xmssmt_sig.vec
8552ec0a204c9ac23b7e98c15bb6567ae82fba54fa5bf47be14c61f7e09c1374  botan-pr5358/xmssmt_verify.vec
15bc970704da6597db7a7bc8562ac15810ef4f4665f2a4159bc59e4e2ad2ed09  botan-pr5358/xmssmt_invalid.vec
23d30266dbd414cae562a98e081bbc9e8baf87573c543df16eef0aa9c9f5e537  openhitls/test_suite_sdv_eal_xmss.data
```

Commands:

```sh
taskset -c 8-15 nice -n 19 python3 -I crosscheck.py --harness $B/xmss-ref-harness --cache $CACHE \
    --bc-kat <bc-test-data>/xmss_kat.txt --botan <botan-3.14.1 dir> --botan-pr <pr5358 dir> \
    --openhitls <openhitls>/test_suite_sdv_eal_xmss.data --summary external.json
```

The results are summarised in `docs/TEST_VECTORS.md` section 5.
