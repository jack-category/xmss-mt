# Batch SHA-256 compression layer

This is the hash layer under the XMSS^MT implementation (RFC 8391, SHA-256,
n = 32, w = 16). It provides one operation: compress N independent jobs, each
of 1..=`MAX_BLOCKS` (4) blocks. It uses whichever kernel mix is fastest on
the CPU it runs on. Every XMSS hash (F, H, H_msg, PRF, PRF_keygen) is a short
fixed-shape compression chain, so everything above this layer reduces to
"make the batch as wide as possible and call `compress_batch`".

All numbers below were measured on a Ryzen 9 7950X (Zen4) pinned at 4.5 GHz.
TSC ticks equal core cycles there (calibrated ratio 1.000). Single-thread
runs were pinned with `taskset -c 2`.

## 1. API

Everything lives in `xmss_mt::sha256` (`src/sha256/`).

### Representation
- `type Cv = [u32; 8]`: word `i` is big-endian digest bytes `4i..4i+4`.
- `type Block = [u32; 16]`: message words, already decoded. Kernels never
  byteswap.
- Helpers: `IV`, `K`, `cv_from_bytes`, `cv_to_bytes`, `block_from_bytes`,
  `block_to_bytes`, `block_from_halves(lo32, hi32)`,
  `midstate(&[u8; 64]) -> Cv`, `compress(&mut Cv, &[Block])` (one
  sequential chain, SHA-NI if available), and `sha256(&[u8]) -> [u8; 32]`
  (one-shot, padded; 2.03 cyc/byte on 1 MiB).

### Batch (AoS) API
```rust
pub enum CvIn<'a>    { Shared(&'a Cv), PerJob(&'a [Cv]) }
pub enum BlockIn<'a> { Shared(&'a Block), SharedScheduled(&'a BlockSchedule), PerJob(&'a [Block]) }

pub fn compress_batch(cv: CvIn<'_>, blocks: &[BlockIn<'_>], out: &mut [Cv]);   // = Planner::global()
impl Planner { pub fn compress_batch(&self, cv, blocks, out) }
```
- The job count is `out.len()`. Every `PerJob` slice must have exactly that
  length; otherwise the call panics. `blocks.len()` is 0..=`MAX_BLOCKS`;
  B = 0 copies the CVs.
- Job `j` computes `out[j] = compress(cv_j, block_0_j, ..., block_{B-1}_j)`,
  with the state kept in registers across blocks.
- A shared block's message schedule (W+K, `BlockSchedule`) is expanded once
  per batch and broadcast. `SharedScheduled` lets callers reuse an expansion
  across batches; for example the PRF/H_msg padding blocks or the
  `toByte(3,32) || SEED` block of PRF_keygen are constant per key.

### Planner and forcing kernels
```rust
Planner::new()                       // detected CPU, built-in cost model, 1 thread
Planner::with_cost_model(CostModel::calibrate())
Planner::only(Kernel::Zmm16)         // force a kernel (None if unsupported)
    .unwrap()
Planner::new().restrict(&[Kernel::ShaNi3, Kernel::Zmm32])
Planner::new().threads(8).par_min_jobs(2048)
planner.plan(Shape::new(cv_per_job, per_job_blocks, shared_blocks), n) -> Plan  // Display: "21xshani-x3 + shani-x4"
```
- `Kernel::ALL` / `Kernel::supported()` enumerate the kernels. Tests and
  benchmarks iterate them and skip any whose `is_supported()` is false.
- CPU detection (`cpu_features()`) runs once and is cached in a `OnceLock`.
  So are the global planner and its tables. There is no other global state.

### SoA level (fused kernels)
The modules `x86::zmm16` (16 lanes, `__m512i`), `x86::ymm8` (8 lanes,
`__m256i`, AVX-512VL) and `x86::xmm4` (4 lanes, `__m128i`, AVX-512VL) all
expose the same safe `#[target_feature]` + `#[inline]` functions:

| fn | meaning |
|---|---|
| `compress(&mut [V;8], &[V;16])` | one group, rolling schedule |
| `compress_n::<N>(&mut [[V;8];N], &[[V;16];N])` | N interleaved groups (**use N=2 for throughput**) |
| `compress_pre` | precomputed-W[64] variant (slower; kept for comparison) |
| `compress_shared(_n)(state, &BlockSchedule)` | block identical in all lanes: no schedule work |
| `load_blocks(&[Block;LANES]) -> [V;16]`, `load_cvs`, `store_cvs` | AoS<->SoA transposes |
| `splat_cv`, `splat_block`, `splat_word` | broadcasts |

State is `[V; 8]`, and lane `j` of `state[i]` is word `i` of job `j`. If you
call these from your own `#[target_feature(enable = "avx512f")]` function
(add `avx512vl` for ymm/xmm), they inline and the state never leaves
registers. That is the intended way to build fused WOTS chain kernels, where
the chain value stays SoA for all 15 steps (see the `zmm16` module docs for
an example). Calling them from code without those features needs `unsafe`
and a CPU check.

`x86::shani::{compress1, compress_bytes}` are the single-stream SHA-NI
entry points. `scalar::{schedule_wk, compress_wk, compress_block}` are the
portable reference.

## 2. Kernels

| kernel | lanes | ISA | notes |
|---|---|---|---|
| `scalar` | 1 | any | portable reference |
| `shani-x1..x4` | 1-4 | SHA, SSE4.1 (x2-x4 also compiled with AVX-512VL when available) | S independent streams interleaved per 4-round group |
| `zmm-x16` | 16 | AVX-512F | one SoA group, rolling W[16] |
| `zmm-x32` | 32 | AVX-512F | two interleaved groups (`compress_n::<2>`) |
| `zmm-x16-pre` | 16 | AVX-512F | W+K[64] expanded up front |
| `ymm-x8` / `ymm-x16` | 8 / 16 | AVX-512F+VL | one / two groups |
| `xmm-x4` | 4 | AVX-512F+VL | one group |

All vector kernels come from a single lane-generic macro
(`x86/simd.rs: sha256_simd!`), instantiated per register width. A round is
4x `vprord` for Σ0/Σ1, `vpternlogd` 0xCA (Ch) and 0xE8 (Maj), and broadcast
K+W adds. The schedule uses `vprord`/`vpsrld` plus `vpternlogd` 0x96
(xor3). AoS kernels transpose blocks in and CVs in/out with
unpack/`shuffle_i32x4` networks; gathers were measured and rejected (see 3).
A partial last call (fewer jobs than lanes) goes through a zeroed stack
buffer.

Correctness does not depend on `-C target-cpu`. Kernels are chosen at run
time. The vector kernels are within ±3% with `-C target-cpu=znver4`; only
the scalar kernel gains (17%, 824 -> 694 cyc).

## 3. Measured costs (Zen4, single thread)

### Per-kernel AoS cost, cycles per compression
These come from `cargo bench --bench sha256 -- kernels`: a linear fit over
batch sizes, at full calls. "PRF" is 1 per-job block with a shared CV;
"chain" is 1 per-job block with per-job CVs (F / WOTS chain); "shared" is
1 shared block with per-job CVs; "H" is a per-job block followed by a shared
padding block (cost per compression).

| kernel | PRF | chain | shared | H |
|---|---:|---:|---:|---:|
| scalar | 850 | 850 | 528 | 730 |
| shani-x1 | 101 | 107 | 79 | 94 |
| shani-x2 | 69.7 | 70.9 | 63.5 | 67.7 |
| **shani-x3** | **56.1** | **57.2** | 44.3 | 52.2 |
| shani-x4 | 58.1 | 59.4 | **35.9** | **49.2** |
| zmm-x16 | 68.5 | 68.8 | 53.4 | 60.9 |
| zmm-x32 | 64.7 | 64.7 | 42.3 | 54.6 |
| zmm-x16-pre | 80.3 | 81.5 | 52.7 | 69.6 |
| ymm-x8 | 79.2 | 79.9 | 68.5 | 74.1 |
| ymm-x16 | 63.9 | 64.3 | 43.8 | 55.0 |
| xmm-x4 | 152 | 153 | 132 | 144 |

### SoA cost, cycles per lane-compression
From `cargo bench --bench sha256 -- soa`. Data stays in registers or L1 in
SoA form, so there are no transposes.

| variant | zmm | ymm | xmm |
|---|---:|---:|---:|
| x1 (one group) | 62.1 | 75.9 | 151.7 |
| x2 (two groups) | **58.8** | 59.3 | 118.1 |
| x1 pre-W[64] | 74.7 | 86.6 | |
| x1 shared block | 47.4 | 64.1 | |
| x2 shared block | **37.5** | 40.3 | |
| x1 chained (dependent) | 70.2 | 79.9 | |
| x2 chained (dependent) | 62.7 | 62.7 | |

Running the zmm16 transposes alone costs 50 cycles for `load_blocks`, 27 for
`load_cvs` and 21 for `store_cvs` per 16 lanes, about 6 cyc/lane together.
That accounts for most of the gap between SoA x2 (58.8) and AoS zmm-x32
(64.7).

### Single stream / latency
- Single block, dependent chain: scalar 824 cyc; SHA-NI 145 cyc wall per
  block in a dependent loop. The rnds2 chain alone is 32 x 4 = 128 cycles.
- `sha256()` of 96 bytes takes 254 cycles; 1 MiB runs at 2.03 cyc/byte.

## 4. Micro-architecture analysis (Zen4)

The probes are in `examples/sha256_uarch.rs` (inline-asm throughput and
latency loops, `cargo run --release --example sha256_uarch`).

**Vector pipes.** A zmm op is double-pumped through two 256-bit halves.
`vpaddd`/`vpternlogd` zmm run 2 per cycle (latency 1). `vprord`/`vpsrld` zmm
run 1 per cycle (latency 2). On ymm, rotates run 2 per cycle and adds 4 per
cycle. A realistic round mix (12 shift/rotate, 6 ternlog, 10 add = 28 ops)
takes exactly 14.0 cycles on zmm and 7.0 on ymm. In practice that means
**2 zmm ops/cycle regardless of mix**: the shift pipes are not the binding
constraint once adds and ternlogs share the remaining slots. Every
rotate-like alternative (`vpshldd`, `vprolvd`, `vpmultishiftqb`,
`vpsllvd`) runs on the same two pipes, so none of them helps. Moves are
eliminated. `vpunpckldq` zmm runs 0.82 per cycle and `vshufi32x4` zmm 1 per
cycle; each costs about 0.5 cycle inside the mix. Gathers cost 17 cycles
(zmm) and 9 (ymm), scatters 22, and they disturb the ALU mix (25.3 vs 14
cycles), so transposes use shuffles.

**Op counts.** A round is 6 rotate/shift, 4 ternlog and 7 add: 17 ops. A
schedule word is 6 shift/rotate, 2 ternlog and 3 add: 11 ops. One
compression of a per-job block is 64·17 + 48·11 + 8 = 1624 ops. At 2 zmm
ops/cycle that is **812 cycles per 16 lanes = 50.75 cyc/lane**; ymm gives
the same per lane (4 ops/cycle, 8 lanes). A shared block (rounds only) is
1096 ops, or **34.25 cyc/lane**. Counting only the shift pipe, the bound is
672 cycles per 16 lanes (42 cyc/lane), so it is not binding.

**Recurrence.** The asm round-chain probe gives 11.2 cyc/round for one zmm
state and 7.1 for ymm (6.8 with a shorter add association), whatever the op
order. Throughput with no dependency is 8.4 and 4.3. A single SoA group is
therefore **latency-bound** at about 64·11.2/16 = 45 cyc/lane for rounds
alone. Hence x2 interleaving. The perf counters agree: x1 zmm has the FP
scheduler full 65% of cycles.

**x2 versus the bound.** zmm x2 SoA runs at 58.8 cyc/lane, 16% over the
port bound of 50.75. The shared-block x2 runs at 37.5, 9% over 34.25. The
remaining loss is register pressure: two states plus two rolling W[16] are
48 live vectors against 32 architectural registers. That produces about 190
spill and reload instructions per 16 rounds, and the counters show the
register file full 35-50% of cycles. Spill loads and stores share issue
bandwidth (a zmm store costs about 2.25 cycles). Three groups (x3) do not
help (62.2 cyc/lane) and add op-cache misses. Fully unrolled 64-round x2
bodies (~4100 instructions) also thrashed the op cache, so bodies are
16-round loops (`for j in 1..4 { seq16!(...) }`).

**SHA-NI.** `sha256rnds2` has latency 4 and throughput 1/cycle, so it
needs at least 4 chains to saturate. `msg1` has latency 3 and throughput
about 1.5/cycle. `msg2` has latency 4 and throughput 0.5/cycle, and shares
the unit with rnds2: 4 rnds2 plus 4 msg2 take 8 cycles. The unit bound is
32 rnds2 + 12 msg2 = **44 cycles per compression** (32 for a shared block).
x3 reaches 56 (27% over) and x4 reaches 58. The x4 stream needs more than
16 xmm registers. SHA instructions are legacy-SSE encoded and can only use
xmm0-15, but compiling the drivers with AVX-512VL lets LLVM keep the other
values in xmm16-31; that removed the spills and is why x2-x4 use
`batch_vl` when VL is available. Shared blocks favour x4 (35.9 cyc, 12% over
32) because their schedule is free.

**Why SHA-NI beats AVX-512 on Zen4.** One core does 64 rounds of one
compression in 44 SHA-unit cycles. The same core needs 50.75 cycles of
vector ALU per lane-compression even with perfect scheduling, and AoS adds
about 6 more for transposes. Zen4's 512-bit datapath is two 256-bit halves,
so zmm gains nothing per lane over ymm. **Hybrid SHA-NI + AVX-512 was tried
and dropped.** rnds2 conflicts with `vprord` zmm (8 + 8 run in 16 cycles,
fully serial) and `vpternlogd` zmm (8 rnds2 + 16 tern = 16 cycles), and
partly with `vpaddd` (10.7). rnds2 plus a 28-op zmm mix takes 20 cycles
versus 14 for the mix alone. The two kernels also cannot share the register
file. A hybrid would therefore be slower than SHA-NI x3 alone.

## 5. Cost model and planner

`CostModel` (`src/sha256/planner.rs`) gives each kernel a linear cost per
**call** in TSC ticks:

```
cost(kernel, shape) = base + cv_per_job·[cv is per-job]
                    + block_per_job·(#per-job blocks) + block_shared·(#shared blocks)
```

A call processes up to `lanes` jobs, and a partial call costs the same as a
full one. The table is `CostModel::zen4()` (the mean of 3 calibrations, as
`base, cv_per_job, block_per_job, block_shared`):

```
scalar      21.7, 0.0,  829.6,  506.2    zmm-x16     62.2, 5.8, 1035.7,  794.5
shani-x1     0.0, 2.5,  101.4,   79.1    zmm-x32    120.0, 1.4, 1968.9, 1240.1
shani-x2     0.0, 1.3,  132.6,  113.2    zmm-x16-pre 36.2,22.0, 1250.2,  796.5
shani-x3     0.0, 3.5,  168.7,  134.2    ymm-x8      18.7, 5.5,  614.9,  530.0
shani-x4     9.7, 4.8,  222.9,  134.9    ymm-x16     50.9, 7.8,  972.2,  642.6
xmm-x4       6.1, 6.1,  601.9,  520.2
```

`CostModel::zen5_placeholder()` is **a placeholder and has not been
measured**. It copies Zen4 and halves the per-block costs of the zmm kernels
(Zen5 has full-width 512-bit pipes). It exists so that the planner path that
mixes zmm and SHA-NI is exercised and visible. Replace it with a real
calibration on Zen5 hardware. `CostModel::for_cpu` picks zen4, the Zen5
placeholder, or zen4 for unknown CPUs. `CostModel::calibrate()` measures the
current machine in about 1.6 s.

**Planner rules.** There are 50 shapes (per-job CV or not, times
per-job/shared block counts up to 4). For each shape that is used, the
planner builds a table once, when the planner is constructed:
- `bulk` is the kernel with the lowest cost per lane at full calls; ties go
  to more lanes.
- `first[n]` and `best[n]` for n < 64 come from an exact DP over "first call
  uses kernel k on min(n, lanes_k) jobs".

`plan`/`compress_batch` peel bulk calls while at least 64 jobs remain, then
follow `first[]`. Per call this costs a table lookup and no allocation. The
planner overhead measured at N = 1 is about 14% of a 177-tick call; that
call is latency-bound anyway.

**Plans chosen on Zen4.** The planner always chooses SHA-NI. AVX-512 never
wins on Zen4 at any N.

| N | chain / PRF (1 per-job block) | H (per-job + shared) |
|---:|---|---|
| 1 | shani-x1 | shani-x1 |
| 2 / 3 / 4 | shani-x2 / x3 / x4 | x2 / x3 / x4 |
| 5 | shani-x2 + shani-x3 | shani-x2 + shani-x3 |
| 8 | 2xshani-x4 | |
| 12 | 4xshani-x3 | 3xshani-x4 |
| 16 | 4xshani-x3 + shani-x4 | |
| 17 | 3xshani-x3 + 2xshani-x4 | 3xshani-x3 + 2xshani-x4 |
| 32 | 8xshani-x3 + 2xshani-x4 | |
| 34 | 10xshani-x3 + shani-x4 | 2xshani-x3 + 7xshani-x4 |
| 48 | 16xshani-x3 | |
| 67 | 21xshani-x3 + shani-x4 | shani-x4 + shani-x3 + 15xshani-x4 |
| 134 | 42xshani-x3 + 2xshani-x4 | 18xshani-x4 + 2xshani-x3 + 14xshani-x4 |
| 1000 | 332xshani-x3 + shani-x4 | x4 bulk |

Shapes with shared blocks (H, PRF_keygen) use x4 as the bulk kernel. With
the Zen5 placeholder the bulk kernel becomes zmm-x32 with SHA-NI remainders:
34 gives shani-x2 + zmm-x32, 67 gives zmm-x32 + shani-x3 + zmm-x32, 12 gives
zmm-x16[12/16], and N < 12 stays on SHA-NI. You can print plans with
`cargo run --release --example sha256_plans`.

**Planner throughput, single thread, cycles per compression** (chain / PRF / H)
from `cargo bench --bench sha256 -- planner`:

| N | chain | PRF | H |
|---:|---:|---:|---:|
| 1 | 117.6 | 173.0 | 144.7 |
| 2 | 85.5 | 97.9 | 75.9 |
| 3 | 73.0 | 78.6 | 60.0 |
| 4 | 71.0 | 71.9 | 54.5 |
| 8 | 65.9 | 64.9 | 51.7 |
| 12 | 60.7 | 61.1 | 51.0 |
| 16 | 60.8 | 59.8 | 50.5 |
| 17 | 61.5 | 60.8 | 52.5 |
| 32 | 59.6 | 58.3 | 49.6 |
| 34 | 58.9 | 57.9 | 50.4 |
| 48 | 58.2 | 57.4 | 49.5 |
| 67 | 58.3 | 56.9 | 49.5 |
| 134 | 57.7 | 56.4 | 49.3 |
| 1000 | 56.9 | 55.7 | 49.0 |
| 1e5 | 57.7 | 56.4 | 49.4 |
| 1e6 | 58.1 | 56.5 | 49.6 |

The N = 1 to 3 rows are latency-bound: one SHA-NI chain is 128 cycles of
rnds2 latency. The measured value depends on how much the out-of-order core
overlaps consecutive calls.

## 6. Threading

`Planner::threads(n)` sets the maximum number of threads; 1 is the default
and means never spawn. `par_min_jobs(n)` sets the batch size below which no
threads are used; the default is `DEFAULT_PAR_MIN_JOBS` = 2048. The batch is
split into chunks that are multiples of 96 jobs (the lcm of all lane counts),
so chunk boundaries fall on full kernel calls.

**Dispatch overhead** (`cargo bench --bench sha256 -- threads`, cores 0-7):

| mechanism | 2 threads | 4 threads | 8 threads |
|---|---:|---:|---:|
| `std::thread::scope` (spawn per batch) | 22 µs | 45 µs | 88 µs |
| rayon, warm pool | 3.6 µs | 4.0 µs | 5.0 µs |
| rayon, cold (pool idle 1 ms) | 8.4 µs | 10.3 µs | 16.8 µs |

Rayon is 5 to 18 times cheaper than spawning threads, so it is the default
(feature `rayon`, on by default). Without the feature, a `std::thread::scope`
fallback is used. The XMSS layer above will also want rayon's nested
parallelism (tree-level parallelism over batched leaves), and work submitted
from inside a rayon task does not oversubscribe.

**Break-even** (warm rayon, µs per batch, chain shape):

| N | 1 thread | 2 | 4 | 8 |
|---:|---:|---:|---:|---:|
| 512 | 6.53 | 8.15 | 6.74 | 7.01 |
| 1024 | 13.0 | 12.0 | 8.9 | 7.6 |
| 2048 | 26.0 | 19.5 | 12.6 | 9.7 |
| 131072 | 1684 | 853 | 433 | 220 |

With a warm pool, threading wins from about 1000 jobs; with a cold pool the
crossover is about 1300 to 1600 jobs. The default of 2048 wins in both
cases. Spawning with `std::thread::scope` does not break even until about 4K
to 32K jobs. At large N the scaling is about 7.5x on 8 threads (1e5 chain:
57.7 to 7.7 cyc/compression per batch). At 1e6 jobs per-job data (about 96
B in and 32 B out per job) exceeds the caches, and the batch becomes
memory-bandwidth-bound: chain 13.1 and PRF 9.5 cyc/compression, about 40-45
GB/s. Batches at the XMSS layer should stay cache-sized (≤ ~1e5 jobs).

**16-thread numbers are not measured.** Cores 8-15 were busy during this
work. The expected crossover is similar, but treat it as provisional until
someone re-runs `-- threads` and `-- planner` on an idle machine.

## 7. Testing

- `tests/sha256_kernels.rs` checks every supported kernel against
  `sha2::compress256` for random inputs, every combination of shared,
  pre-scheduled and per-job blocks with shared or per-job CVs for
  B = 0..=3 (plus `MAX_BLOCKS`), N = 0..=100 plus
  {134, 301, 4096, 100003}, mixed and restricted planners, threaded
  batches, and length-mismatch panics.
- `tests/sha256_kat.rs` runs the FIPS 180-4 vectors, compares one-shot
  `sha256` with `sha2` for lengths 0..=600, and covers helper round trips
  and midstates.
- `tests/sha256_soa.rs` checks every SoA function of each width against the
  scalar reference.
- Unsupported kernels are skipped. Fault injection (a corrupted transpose or
  a corrupted SHA-NI shuffle) was confirmed to fail the suite.
- The `test` profile uses opt-level 2, so the large-N tests run fast.

## 8. Reproducing

```
taskset -c 2 cargo bench --bench sha256                   # kernels, soa, single, planner
taskset -c 2 cargo bench --bench sha256 -- kernels        # one section
taskset -c 0-7 cargo bench --bench sha256 -- threads      # dispatch + break-even
taskset -c 2 cargo bench --bench sha256 -- calibrate      # prints a CostModel table
cargo run --release --example sha256_uarch                # instruction probes
cargo run --release --example sha256_perf -- soa-z2 1000000   # perf-stat driver
cargo run --release --example sha256_plans                # planner decisions
```

## 9. Next tuning steps

1. **Fused WOTS chain kernel.** WOTS chains are most of the work: 15 steps
   of PRF(key), PRF(bitmask) and F per chain, all with a constant
   per-tree-key midstate. Keep 3 SHA-NI streams, or 32 SoA lanes on Zen5,
   resident across the steps, and compute the bitmask and key PRFs in the
   same pass. This removes the AoS round trip, the CV loads and stores, and
   the planner call per step, which are worth roughly 5-15% at small N
   (table in 5: 61 to 66 cyc at N = 8..17 versus 56 to 57 at large N).
2. **Partially-constant schedules for PRF, F and H padding.** In F and PRF
   second blocks, words 8..15 are constant (padding and the length 768).
   In W[16..31], σ1 of W14/W15 (t = 16, 17) and σ0 of W8..W15
   (t = 23..30) fold to constants, and W+K for rounds 8..15 is a
   broadcast constant. That is about 60 of 1624 ops, or ~4% on the
   AVX-512 path. On SHA-NI, `msg1(W8..11, W12..15)` and the K-adds of
   rounds 8..15 are precomputable, which saves maybe 2-3%. These gains are
   modest but cheap once there is a fused chain kernel.
3. **Reduce x2 spills** (Zen5 or other zmm-favouring CPUs). Store the
   rolling schedule in memory one group ahead (software pipelining). That
   turns 48 live vectors into about 32 plus predictable loads, and should
   move zmm x2 from 16% over the bound towards about 5%.
4. **Cheaper AoS transposes.** Load blocks through `vpermt2d` networks or
   masked broadcasts, or let callers keep SoA and use the SoA API directly.
   This saves up to about 6 cyc/lane on AoS AVX-512 kernels. It does not
   matter on Zen4, where SHA-NI wins anyway.
5. **SHA-NI x3/x4 scheduling.** These run 27% over the 44-cycle unit bound.
   A schedule-one-group-ahead variant was tried and gave mixed results
   (x2 −4%, x4 +5%), so it was not kept. An asm version with explicit
   register allocation might close part of the gap.
6. **Zen5 calibration.** Run `-- calibrate` and replace
   `zen5_placeholder()` with the result. Expect zmm-x32 to win for large N
   there, which is why the planner already supports mixed kernels.
7. **Runtime calibration at startup** is supported (`CostModel::calibrate`)
   but not used by default, to keep start-up deterministic. Revisit this if
   unknown CPUs matter.
