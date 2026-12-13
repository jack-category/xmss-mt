# Design, part 4: parameter table and cost estimates

This is part of the XMSS^MT design; [DESIGN.md](DESIGN.md) is the index. This file covers
section 6. All numbers come from a Python cost model (formulas below) plus the BDS control-flow
simulation described in [design-traversal.md](design-traversal.md) §3.1. **All cycle numbers are
placeholders.** Replace c16, c8, c_ni and η with the measurements in `docs/BATCH_HASH.md` once
they exist, and re-run the formulas. Only the compression counts are exact.

## 6. Parameter sets

### 6.1 Formulas

Unit costs (SHA-256 compressions; [design-spec.md](design-spec.md) §1.4):

```
leaf           L  = 67·2 + 67·15·4 + 66·6            = 4550
tree           T(h') = 2^h'·L + (2^h'−1)·6
WOTS sign      Ws = 134 + 4·Σd        E = 2130, max 3974     (E[Σd] = 499.0)
WOTS pkFromSig Wv = 4·Σ(15−d)         E = 2024, max 3960     (E[Σ(15−d)] = 506.0)
r + H_msg      B  = 1 + 2 + ceil((mlen+9)/64)   = 4 for mlen ≤ 55 (tables assume mlen = 32)

sizes:   sig = ceil(h/8) + 32 + d·(67 + h')·32 ;  pk = 4 + 64 = 68 ;  seed-form sk = 4 + 128 (+ our header)
keygen:  pk only = T(h') ;  signer init = d·T(h')   (root signatures +(d−1)·Ws, negligible)
verify:  B − 1 + d·(Wv + 396 + 6h')                  (H_msg 3 + per layer)
sign:
  (a) BDS   = B + Ws + Lavg·L + Havg·6 + Wroll·Ws    (Lavg, Havg, Wroll from simulation)
  (b)       = B + Ws + L + 6 + U          U = Σ_{i=1}^{d−1} [ T(h')/2^(h'(i+1)) + Ws/2^(h'i) ]
  (cs)      = B + 4·E[Σ(d mod s)] + L + 6 + U         E[Σ(d mod s)] = 0, 33.8, 100.2, 232.6 for s = 1,2,4,8
memory:
  (a) xmss-reference layout: idx + 4n + (2d−1)·[(h'+1)n + 4 + h'+1 + h'n + ⌊h'/2⌋n + (h'−k)(7+n) + (2^k−k−1)n + 4] + (d−1)·2144
  (b) (2d−1)·(2^(h'+1)−1)·32 + 2(d−1)·2144
  (cs) (b) + 2^h'·67·⌈16/s⌉·32          (+ lookahead slots, not included)
```

Wall clock:

```
T_1core  = C · c / f
T_16core = C · c / (16 · f · η)                  throughput_16 = 16·f·η / (C·c)
latency (critical path), x16 kernel with lane-utilization u, SHA-NI for width-1 steps:
  sign (b)   ≈ 4·c_ni + (10 + ⌈4·E[Σd] / (16·0.9)⌉) · 16·c16
  sign (cs)  ≈ 4·c_ni + memcpy(sig) + ⌈4·E[Σ(d mod s)] / (16·0.8)⌉ · 16·c16
  verify     ≈ 3·c_ni + ⌈d(66+h')·4/16⌉·16·c16                                  (address-only up front)
               + d·[ (⌈4·E[Σ(15−d)]/(16·0.9)⌉ + 4)·16·c16                      (chains)
                     + Σ_{w ∈ 33,17,8,4,2,1,1} 2·min(⌈w/16⌉·16·c16, w·c_ni)   (L-tree data)
                     + 2·h'·c_ni ]                                              (auth path data)
  sign BDS inline ≈ sign (b) + (BDS − B − Ws)·c16  (avg);  worst: C_worst·c16
```

Placeholders: f = 4.5 GHz (dev box pinned), c16 = 50 cycles/compression (Zen4 AVX-512 x16,
amortized per lane) or 25 (Zen5), c_ni = 130 (SHA-NI single stream, both), η = 0.9 (16-core
efficiency), memcpy 32 B/cycle. One x16 call = 16·c16 cycles.

### 6.2 Sizes and exact compression counts

"(k=…)" is the BDS k satisfying HRB13's condition `(h'−k)/2 ≥ d−1` with the lowest simulated
cost. `*` = no k satisfies it (h' = 5). Those BDS numbers are for the reference schedule, which
the simulation shows producing **invalid signatures** for 40/8 and 60/12 (design-traversal.md
§3.1); with the guard fix the costs are the same on average and max leaves/sig drops to 8.

| set | h' | sig B | pk B | idx B | keygen, pk only (1 tree) | keygen, signer init (d trees) | sign, BDS avg / worst (k) | sign, (b) avg | sign, (c1) | sign, (c4) | verify avg / worst |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 20/2 | 10 | 4963 | 68 | 3 | 4.67 M | 9.33 M | 13.5 K / 21.7 K (k=8) | 6696 | 4567 | 4967 | 4963 / 8835 |
| 20/4 | 5 | 9251 | 68 | 3 | 145.8 K | 583.1 K | 14.2 K / 52.4 K (k=0*) | 6906 | 4776 | 5176 | 9803 / 17.5 K |
| 40/2 | 20 | 5605 | 68 | 5 | 4.78 G | 9.55 G | 36.3 K / 44.5 K (k=8) | 6690 | 4560 | 4961 | 5083 / 8955 |
| 40/4 | 10 | 9893 | 68 | 5 | 4.67 M | 18.66 M | 22.1 K / 38.7 K (k=4) | 6696 | 4567 | 4967 | 9923 / 17.7 K |
| 40/8 | 5 | 18469 | 68 | 5 | 145.8 K | 1.17 M | 14.2 K / 86.6 K (k=0*) | 6906 | 4776 | 5176 | 19.6 K / 35.1 K |
| 60/3 | 20 | 8392 | 68 | 8 | 4.78 G | 14.33 G | 40.7 K / 53.0 K (k=6) | 6690 | 4560 | 4961 | 7623 / 13.4 K |
| **60/6** | 10 | 14824 | 68 | 8 | 4.67 M | 27.99 M | 24.9 K / 55.8 K (k=0) | 6696 | **4567** | 4967 | 14.9 K / 26.5 K |
| 60/12 | 5 | 27688 | 68 | 8 | 145.8 K | 1.75 M | 14.3 K / 120.7 K (k=0*) | 6906 | 4776 | 5176 | 29.4 K / 52.6 K |

Sanity checks against RFC 8391 Table 5: signature sizes match exactly. RFC's "Sign" column (F+H
calls, HRB13 worst case) for 60/6 is 7,227 calls ≈ 6.75 leaves of 1071 F+H calls, consistent
with our simulated BDS max of 7 leaves/sig. RFC's "Verify" 6,894 = 6·(67·16 + 67 + 10) F+H
calls matches our worst-case verify formula (26.5 K compressions = 6·(990·4 + 76·6) + 3).

The secret key in seed form is 132 bytes plus our header (design-spec.md §2). xmss-reference/
liboqs serialize the BDS state into the sk: 6002 bytes for 20/2, which equals the column
"BDS state, k=0" below plus the 4-byte OID.

### 6.3 Memory per key

| set | BDS state, k=0 | BDS state, chosen k | (b) full subtrees | (c1) s=1 | (c2) s=2 | (c4) s=4 | (c8) s=8 |
|---|---|---|---|---|---|---|---|
| 20/2 | 5.9 KiB | 28.1 KiB (k=8) | 196.1 KiB | 33.7 MiB | 16.9 MiB | 8.6 MiB | 4.4 MiB |
| 20/4 | 10.7 KiB | 10.7 KiB (k=0*) | 26.3 KiB | 1.1 MiB | 562.3 KiB | 294.3 KiB | 160.3 KiB |
| 40/2 | 9.4 KiB | 31.6 KiB (k=8) | 192.0 MiB | 33.7 GiB | 16.9 GiB | 8.6 GiB | 4.4 GiB |
| 40/4 | 14.9 KiB | 16.2 KiB (k=4) | 460.3 KiB | 33.9 MiB | 17.2 MiB | 8.8 MiB | 4.6 MiB |
| 40/8 | 23.9 KiB | 23.9 KiB (k=0*) | 58.8 KiB | 1.1 MiB | 594.8 KiB | 326.8 KiB | 192.8 KiB |
| 60/3 | 16.2 KiB | 24.0 KiB (k=6) | 320.0 MiB | 33.8 GiB | 17.1 GiB | 8.7 GiB | 4.5 GiB |
| **60/6** | 23.9 KiB | 23.9 KiB (k=0) | 724.6 KiB | **34.2 MiB** | 17.5 MiB | 9.1 MiB | 4.9 MiB |
| 60/12 | 37.2 KiB | 37.2 KiB (k=0*) | 91.3 KiB | 1.1 MiB | 627.3 KiB | 359.3 KiB | 225.3 KiB |

For h' = 20, (c) is infeasible and (b) is large. The (b') two-level layout
(design-traversal.md §3.2) needs ~0.25 MiB per layer at 2 leaves/sig, i.e. ≈9.1 K
compressions/sig.

### 6.4 Wall clock, Zen4 placeholders (c16 = 50, c_ni = 130, 4.5 GHz, η = 0.9)

| set | keygen 1c | keygen 16c | sign thrpt 16c: BDS | (b) | (c1) | (c4) | sign lat: BDS avg / worst | (b) | (c1) | (c2) | (c4) | verify lat | verify thrpt 16c | restart 16c avg / worst |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 20/2 | 103.7 ms | 7.2 ms | 96.0K/s | 193.5K/s | 283.8K/s | 260.9K/s | 152.9 µs / 240.8 µs | 26.6 µs | 0.2 µs | 2.2 µs | 5.9 µs | 64.7 µs | 261.1K/s | 9.0 ms / 10.8 ms |
| 20/4 | 6.5 ms | 450 µs | 91.0K/s | 187.7K/s | 271.4K/s | 250.4K/s | 161.2 µs / 581.8 µs | 26.6 µs | 0.2 µs | 2.2 µs | 5.9 µs | 127.4 µs | 132.2K/s | 0.62 ms / 0.79 ms |
| 40/2 | 1.8 min | 7.37 s | 35.7K/s | 193.7K/s | 284.2K/s* | 261.2K/s* | 405.7 µs / 494.3 µs | 26.6 µs | 0.2 µs* | 2.2 µs* | 5.9 µs* | 66.8 µs | 255.0K/s | 9.22 s / 11.06 s |
| 40/4 | 207.3 ms | 14.4 ms | 58.7K/s | 193.5K/s | 283.8K/s | 260.9K/s | 248.4 µs / 430.5 µs | 26.6 µs | 0.2 µs | 2.2 µs | 5.9 µs | 129.4 µs | 130.6K/s | 19.8 ms / 25.2 ms |
| 40/8 | 13.0 ms | 900 µs | 90.9K/s | 187.7K/s | 271.4K/s | 250.4K/s | 161.2 µs / 961.7 µs | 26.6 µs | 0.2 µs | 2.2 µs | 5.9 µs | 254.6 µs | 66.1K/s | 1.3 ms / 1.7 ms |
| 60/3 | 2.7 min | 11.06 s | 31.8K/s | 193.7K/s | 284.2K/s* | 261.2K/s* | 455.2 µs / 589.1 µs | 26.6 µs | 0.2 µs* | 2.2 µs* | 5.9 µs* | 100.2 µs | 170.0K/s | 14.74 s / 18.43 s |
| **60/6** | 311 ms | **21.6 ms** | 51.9K/s | 193.5K/s | **283.8K/s** | 260.9K/s | 280.1 µs / 620.5 µs | 26.6 µs | **0.2 µs** | 2.2 µs | 5.9 µs | 194.1 µs | 87.1K/s | 30.6 ms / 39.6 ms |
| 60/12 | 19.4 ms | 1.3 ms | 90.9K/s | 187.7K/s | 271.4K/s | 250.4K/s | 161.2 µs / 1.3 ms | 26.6 µs | 0.2 µs | 2.2 µs | 5.9 µs | 381.9 µs | 44.1K/s | 2.0 ms / 2.6 ms |

`*` = (c) needs 17 to 34 GiB of chain cache at h' = 20; shown for comparison only.

Single-core signing throughput is the 16-core figure divided by 16·η = 14.4. For 60/6:
BDS 3.6 K/s, (b) 13.4 K/s, (c1) 19.7 K/s.

### 6.5 Wall clock, Zen5 placeholders (c16 = 25, otherwise as above)

| set | keygen 1c | keygen 16c | sign thrpt 16c: BDS | (b) | (c1) | (c4) | sign lat: BDS avg / worst | (b) | (c1) | (c2) | (c4) | verify lat | verify thrpt 16c | restart 16c avg / worst |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 20/2 | 51.8 ms | 3.6 ms | 192.0K/s | 387.1K/s | 567.6K/s | 521.8K/s | 76.5 µs / 120.4 µs | 13.4 µs | 0.2 µs | 1.2 µs | 3.1 µs | 33.3 µs | 522.2K/s | 4.5 ms / 5.4 ms |
| 20/4 | 3.2 ms | 225 µs | 181.9K/s | 375.3K/s | 542.8K/s | 500.7K/s | 80.7 µs / 290.9 µs | 13.4 µs | 0.2 µs | 1.2 µs | 3.1 µs | 65.0 µs | 264.4K/s | 0.31 ms / 0.39 ms |
| 40/2 | 53.1 s | 3.69 s | 71.5K/s | 387.4K/s | 568.4K/s* | 522.5K/s* | 202.9 µs / 247.1 µs | 13.4 µs | 0.2 µs* | 1.2 µs* | 3.1 µs* | 34.9 µs | 509.9K/s | 4.61 s / 5.53 s |
| 40/4 | 103.7 ms | 7.2 ms | 117.3K/s | 387.1K/s | 567.6K/s | 521.8K/s | 124.3 µs / 215.3 µs | 13.4 µs | 0.2 µs | 1.2 µs | 3.1 µs | 66.6 µs | 261.2K/s | 9.9 ms / 12.6 ms |
| 40/8 | 6.5 ms | 450 µs | 181.9K/s | 375.3K/s | 542.8K/s | 500.7K/s | 80.7 µs / 480.8 µs | 13.4 µs | 0.2 µs | 1.2 µs | 3.1 µs | 129.9 µs | 132.2K/s | 0.65 ms / 0.84 ms |
| 60/3 | 1.3 min | 5.53 s | 63.7K/s | 387.4K/s | 568.4K/s* | 522.5K/s* | 227.7 µs / 294.6 µs | 13.4 µs | 0.2 µs* | 1.2 µs* | 3.1 µs* | 52.4 µs | 340.0K/s | 7.37 s / 9.22 s |
| **60/6** | 155.5 ms | **10.8 ms** | 103.9K/s | 387.1K/s | **567.6K/s** | 521.8K/s | 140.1 µs / 310.2 µs | 13.4 µs | **0.2 µs** | 1.2 µs | 3.1 µs | 99.9 µs | 174.2K/s | 15.3 ms / 19.8 ms |
| 60/12 | 9.7 ms | 675 µs | 181.9K/s | 375.3K/s | 542.8K/s | 500.7K/s | 80.7 µs / 670.8 µs | 13.4 µs | 0.2 µs | 1.2 µs | 3.1 µs | 194.9 µs | 88.2K/s | 0.98 ms / 1.3 ms |

### 6.6 Reading the tables

- **Signing throughput is the same for every parameter set** under (b)/(c): ≈1 leaf per
  signature, the irreducible cost of building each bottom leaf once. BDS costs 3x to 9x more
  hashing than (c1) (2x to 6x more than (b)); the gap is largest for the h' = 20 sets.
- **d trades keygen, restart and verify time against signature size.** h' = 20 means minutes of
  single-core keygen and ≥ 10 s restart on 16 cores. h' = 5 doubles verify time and signature
  size relative to h' = 10.
- **h decides lifetime at full speed:** 2^20 signatures last ≈3.7 s at the 16-core (c1) ceiling
  (Zen4 placeholder), 2^40 ≈ 45 days, 2^60 ≈ 1.3·10^5 years. If the deployment really signs at
  10^5/s, the 40-bit sets are marginal and 20-bit sets are unusable.
- With (c1), signing latency is dominated by the WAL wait (if a reservation is not already
  durable) and by memcpy, not by hashing. The WAL's group commit, not SHA-256, is the latency
  floor (design-state.md §5.3).
- 60/6 with (c1) is the balanced choice: 14.8 KB signatures, 22 ms keygen and 40 ms worst restart
  on 16 cores, 34 MiB per key, ≈280 K sig/s (Zen4 ph.) and ≈87 K verifies/s batched.
