# xmss-ref-harness

A small C harness around the XMSS reference implementation
([XMSS/xmss-reference](https://github.com/XMSS/xmss-reference), pinned at
`171ccbd26f098542a67eb5d2b128281c80bd71a6`, CC0) that dumps XMSS / XMSS^MT
values as JSON. It's the oracle behind `tests/vectors/`. The reference
sources aren't vendored here. `fetch-xmss-reference.sh` clones the pinned
commit.

| file | purpose |
|---|---|
| `fetch-xmss-reference.sh [DIR]` | clone xmss-reference at the pinned commit (default `./xmss-reference`) |
| `fetch-liboqs-kats.sh [DIR]` | sparse-clone the liboqs 0.17.0 XMSS KAT files (for `crosscheck.py`) |
| `Makefile` | builds `xmss-ref-harness`, `upstream-vectors` and `fastcore-seq` into `$(BUILD)` |
| `harness.c` | the harness (`#include`s the reference `wots.c`, `xmss_commons.c` and `xmss_core.c` to reach their `static` helpers) |
| `fastcore_seq.c` | keygen plus consecutive signing with the reference BDS core (`xmss_core_fast.c`) |
| `gen_vectors.py` | regenerates `tests/vectors/*.json` (stdlib Python, caches harness runs) |
| `crosscheck.py` | checks external vectors against the harness: liboqs KATs, bc-test-data, Botan, the Botan XMSS^MT PR, openHiTLS, the reference's own `test/vectors.c` output, and the reference BDS core |
| `check_vectors.py` | independent pure-Python (stdlib) XMSS^MT, transcribed from the RFC. It re-checks every value in `tests/vectors/` without the C code |

## Build

Requires a C compiler, GNU make, and OpenSSL libcrypto (headers too). Linux
is assumed (`fork`, `sched_getaffinity`).

```sh
cd tools/ref-harness
./fetch-xmss-reference.sh /some/dir/xmss-reference
make XMSS_REF=/some/dir/xmss-reference BUILD=/some/dir/build
make XMSS_REF=/some/dir/xmss-reference BUILD=/some/dir/build check   # takes a few seconds
```

On a shared machine, run everything under `taskset`/`nice`. For example,
`taskset -c 8-15 nice -n 19 make ...`. The node-table builder (`sign-batch`,
`subtree`, `keygen --parallel`) forks one worker per CPU in its affinity
mask. Override the count with `XMSS_HARNESS_PROCS=N`.

## Commands

All commands print one JSON object per line on stdout. Byte strings are
lowercase hex. Integers are JSON numbers and may be larger than 2^53. `S` is
`SK_SEED || SK_PRF || PUB_SEED` (3n bytes of hex). The default seed is the
bytes `00 01 .. 5f`, the same as the reference `test/vectors.c`. `P` is a
parameter-set name such as `XMSSMT-SHA2_60/6_256` or `XMSS-SHA2_10_256`.
Wherever a byte-string argument is accepted, `@path` reads raw bytes from a
file.

| command | output |
|---|---|
| `prims [--seed S]` | PRF, PRF_keygen, tweaked F and H (with derived key/bitmask), and H_msg on sample inputs and addresses |
| `wots --param P [--layer L --tree T --ots I] [--msg HEX32] [--ots-addr w0,..,w7 --ltree-addr w0,..,w7]` | WOTS+ sk, pk, chain lengths, signature, pk-from-sig, L-tree rows and leaf |
| `subtree --param P [--layer L --tree T] [--nodes] [--auth i,j,..]` | subtree root, all node levels (`--nodes`), and auth paths |
| `keygen --param P [--seed S] [--parallel]` | pk (`OID\|\|root\|\|PUB_SEED`) and the reference secret key |
| `sign --param P --idx I --msg HEX [--root HEX] [--no-trace]` | signature at index `I` from the reference signer, a reference verification result, and a verification trace |
| `sign-batch --param P --idx-list I1,I2,.. --msg M[,M2,..] [--root HEX] [--cross-check]` | many signatures for one key, building each subtree only once (used for h'=20) |
| `sign-raw --param P --idx I --msg HEX` | the unpatched reference signer, used to demonstrate the last-index bug |
| `verify --param P --pk X --msg X --sig X [--trace]` | `{"valid":bool}`. Exit status is 0 if valid and 1 if invalid. `X` is hex or `@file`. pk may include the 4-byte OID |

`verify` doubles as a **verify-only CLI for CI**. Write the Rust
implementation's pk, message and signature to files, then run
`xmss-ref-harness verify --param XMSSMT-SHA2_60/6_256 --pk @pk.bin --msg @m.bin --sig @sig.bin`.

### What is the reference's, and what is the harness's

All hashing, WOTS+, L-tree, treehash, signing and verification is done by
the unmodified reference code. The harness adds these pieces:

* Recording loops. They record L-tree rows, tree node levels and per-layer
  roots during verification. Each one is checked against the corresponding
  reference routine, and the harness aborts with exit status 3 on any
  mismatch.
* `sign-batch` builds each subtree once as a node table, using reference
  `gen_leaf_wots` and `thash_h`. Leaves are computed by forked worker
  processes, not threads, because OpenSSL 3's one-shot `SHA256()` does an
  algorithm fetch per call and scales poorly across threads. It then assembles
  signatures from reference `prf`, `hash_message` and `wots_sign` plus auth
  paths from the node table. Every signature is verified with the unmodified
  reference verifier. `--cross-check` also compares each signature
  byte-for-byte with the reference signer `xmssmt_core_sign()`; this was done
  for 20/4 and 60/6, including index 2^h-1. `sign-batch` exists because the
  plain reference core recomputes every layer's subtree on every signature.
  That takes about 0.9 CPU-seconds per h'=10 subtree and about 15
  CPU-minutes per h'=20 subtree.
* **Last-index workaround.** At `idx == 2^h - 1`, `xmssmt_core_sign()` (both
  `xmss_core.c` and `xmss_core_fast.c` at the pinned commit) wipes the
  secret key *before* signing. It still returns 0, but the signature has an
  all-`ff` index field and doesn't verify. `sign-raw` shows this. To get a
  correct signature, `sign` passes the signer a copy of the parameters with
  `full_height + 1`. That field is used only by the exhaustion check. The
  output is verified with the real parameters.

## Regenerating `tests/vectors`

```sh
B=/some/dir/build; CACHE=/some/dir/cache
taskset -c 8-15 nice -n 19 python3 -I gen_vectors.py --harness $B/xmss-ref-harness \
    --out ../../tests/vectors --cache $CACHE --jobs 8
# cross-checks (liboqs KATs, reference test/vectors.c digests, BDS core):
./fetch-liboqs-kats.sh /some/dir/liboqs-kats
taskset -c 8-15 nice -n 19 $B/upstream-vectors > /some/dir/upstream.txt
taskset -c 8-15 nice -n 19 python3 -I crosscheck.py --harness $B/xmss-ref-harness --cache $CACHE \
    --liboqs-kats /some/dir/liboqs-kats/tests/KATs/sig_stfl/xmss --upstream-output /some/dir/upstream.txt \
    --fastcore $B/fastcore-seq --vectors-dir ../../tests/vectors \
    --summary /some/dir/summary.json --vectors-out ../../tests/vectors/liboqs_kats_crosschecked.json
```

Re-check the vector files without the C code (takes a few seconds):

```sh
python3 -I check_vectors.py ../../tests/vectors
```

A full run from an empty cache takes about 4 CPU-hours, or about 35 minutes
on 8 cores. Nearly all of that is the h'=20 sets (40/2, 60/3): each distinct
h'=20 subtree takes about 15 CPU-minutes, and the two keys plus the 60/3 and
40/2 signatures need 14 of them. The 60/3 signatures alone took 7500 CPU-s
(16 minutes on 8 cores). Everything else finishes in a few CPU-minutes.
