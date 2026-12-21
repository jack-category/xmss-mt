// Copyright (C) 2026 Category Labs, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

//! Instruction-level latency/throughput probes for the instructions the
//! SHA-256 kernels are built from (x86-64 only).
//!
//! Run pinned to one core:
//!   taskset -c 2 cargo run --release --example sha256_uarch
//!
//! Each probe is an inline-asm loop of 128 copies of a short instruction
//! group. "lat" probes form a single dependency chain; "tp" probes use 8
//! (or more) independent chains so that only port pressure limits them.
//! Results are in TSC ticks per instruction (or per group), calibrated
//! against a 1-cycle scalar `add` chain; on the dev box TSC == core clock.

#[cfg(target_arch = "x86_64")]
mod probes {
    use core::arch::asm;
    use core::arch::x86_64::_rdtsc;

    const ITERS: u64 = 20_000;
    const REPS: u64 = 16; // .rept count in each asm body

    /// Runs `f(ITERS)` a few times; returns min ticks per loop iteration.
    fn ticks_per_iter(f: &dyn Fn(u64)) -> f64 {
        let mut best = f64::MAX;
        for _ in 0..7 {
            let t0 = unsafe { _rdtsc() };
            f(ITERS);
            let t1 = unsafe { _rdtsc() };
            best = best.min((t1 - t0) as f64 / ITERS as f64);
        }
        best
    }

    macro_rules! probe {
        ($body:literal) => {
            |n: u64| {
                // SAFETY: the asm only touches vector registers, which are
                // declared clobbered via clobber_abi, plus the loop counter.
                // The enclosing fn enables the required target features.
                unsafe {
                    asm!(
                        "vpxord zmm0, zmm0, zmm0",
                        "2:",
                        ".rept 16",
                        $body,
                        ".endr",
                        "dec r11",
                        "jnz 2b",
                        inout("r11") n => _,
                        clobber_abi("C"),
                        options(nostack),
                    )
                }
            }
        };
    }

    struct Ctx {
        scale: f64,
    }
    impl Ctx {
        fn report(&self, name: &str, per_rept: u64, f: &dyn Fn(u64)) {
            let t = ticks_per_iter(f) / self.scale;
            let per = t / (REPS * per_rept) as f64;
            println!(
                "{name:<58} {per:7.3} cyc/instr   ({:.2} instr/cyc)",
                1.0 / per
            );
        }
        fn report_group(&self, name: &str, groups_per_rept: u64, f: &dyn Fn(u64)) {
            let t = ticks_per_iter(f) / self.scale;
            let per = t / (REPS * groups_per_rept) as f64;
            println!("{name:<58} {per:7.3} cyc/group");
        }
    }

    #[target_feature(enable = "avx512f,avx512vl,avx512bw,avx512vbmi,avx512vbmi2,sha,sse4.1")]
    pub fn run() {
        // Calibrate: a dependent scalar add chain is exactly 1 cycle/op.
        let cal = |n: u64| unsafe {
            asm!(
                "2:",
                ".rept 16",
                "add {x}, 1", "add {x}, 1", "add {x}, 1", "add {x}, 1",
                "add {x}, 1", "add {x}, 1", "add {x}, 1", "add {x}, 1",
                ".endr",
                "dec {n}",
                "jnz 2b",
                n = inout(reg) n => _,
                x = out(reg) _,
                options(nostack),
            )
        };
        let raw = ticks_per_iter(&cal) / (REPS * 8) as f64;
        println!("calibration: {raw:.3} TSC ticks per 1-cycle add (scaling results by this)\n");
        let c = Ctx { scale: raw };

        println!("--- AVX-512 integer ops ---");
        c.report("vprord zmm lat", 1, &probe!("vprord zmm1, zmm1, 7"));
        c.report(
            "vprord zmm tp (8 chains)",
            8,
            &probe!(
                "vprord zmm1, zmm1, 7\nvprord zmm2, zmm2, 7\nvprord zmm3, zmm3, 7\nvprord zmm4, zmm4, 7\n\
                 vprord zmm5, zmm5, 7\nvprord zmm6, zmm6, 7\nvprord zmm7, zmm7, 7\nvprord zmm8, zmm8, 7"
            ),
        );
        c.report(
            "vprord ymm tp (8 chains)",
            8,
            &probe!(
                "vprord ymm1, ymm1, 7\nvprord ymm2, ymm2, 7\nvprord ymm3, ymm3, 7\nvprord ymm4, ymm4, 7\n\
                 vprord ymm5, ymm5, 7\nvprord ymm6, ymm6, 7\nvprord ymm7, ymm7, 7\nvprord ymm8, ymm8, 7"
            ),
        );
        c.report(
            "vprord xmm tp (8 chains)",
            8,
            &probe!(
                "vprord xmm1, xmm1, 7\nvprord xmm2, xmm2, 7\nvprord xmm3, xmm3, 7\nvprord xmm4, xmm4, 7\n\
                 vprord xmm5, xmm5, 7\nvprord xmm6, xmm6, 7\nvprord xmm7, xmm7, 7\nvprord xmm8, xmm8, 7"
            ),
        );
        c.report(
            "vpsrld zmm tp (8 chains)",
            8,
            &probe!(
                "vpsrld zmm1, zmm1, 3\nvpsrld zmm2, zmm2, 3\nvpsrld zmm3, zmm3, 3\nvpsrld zmm4, zmm4, 3\n\
                 vpsrld zmm5, zmm5, 3\nvpsrld zmm6, zmm6, 3\nvpsrld zmm7, zmm7, 3\nvpsrld zmm8, zmm8, 3"
            ),
        );
        c.report("vpaddd zmm lat", 1, &probe!("vpaddd zmm1, zmm1, zmm2"));
        c.report(
            "vpaddd zmm tp (8 chains)",
            8,
            &probe!(
                "vpaddd zmm1, zmm1, zmm9\nvpaddd zmm2, zmm2, zmm9\nvpaddd zmm3, zmm3, zmm9\nvpaddd zmm4, zmm4, zmm9\n\
                 vpaddd zmm5, zmm5, zmm9\nvpaddd zmm6, zmm6, zmm9\nvpaddd zmm7, zmm7, zmm9\nvpaddd zmm8, zmm8, zmm9"
            ),
        );
        c.report(
            "vpaddd ymm tp (8 chains)",
            8,
            &probe!(
                "vpaddd ymm1, ymm1, ymm9\nvpaddd ymm2, ymm2, ymm9\nvpaddd ymm3, ymm3, ymm9\nvpaddd ymm4, ymm4, ymm9\n\
                 vpaddd ymm5, ymm5, ymm9\nvpaddd ymm6, ymm6, ymm9\nvpaddd ymm7, ymm7, ymm9\nvpaddd ymm8, ymm8, ymm9"
            ),
        );
        c.report(
            "vpternlogd zmm lat",
            1,
            &probe!("vpternlogd zmm1, zmm2, zmm3, 0x96"),
        );
        c.report(
            "vpternlogd zmm tp (8 chains)",
            8,
            &probe!(
                "vpternlogd zmm1, zmm9, zmm10, 0x96\nvpternlogd zmm2, zmm9, zmm10, 0x96\n\
                 vpternlogd zmm3, zmm9, zmm10, 0x96\nvpternlogd zmm4, zmm9, zmm10, 0x96\n\
                 vpternlogd zmm5, zmm9, zmm10, 0x96\nvpternlogd zmm6, zmm9, zmm10, 0x96\n\
                 vpternlogd zmm7, zmm9, zmm10, 0x96\nvpternlogd zmm8, zmm9, zmm10, 0x96"
            ),
        );
        c.report(
            "vpaddd zmm, zmm, [bcst] tp (8 chains)",
            8,
            &probe!(
                "vpaddd zmm1, zmm1, dword ptr [rsp-64]{{1to16}}\nvpaddd zmm2, zmm2, dword ptr [rsp-64]{{1to16}}\n\
                 vpaddd zmm3, zmm3, dword ptr [rsp-64]{{1to16}}\nvpaddd zmm4, zmm4, dword ptr [rsp-64]{{1to16}}\n\
                 vpaddd zmm5, zmm5, dword ptr [rsp-64]{{1to16}}\nvpaddd zmm6, zmm6, dword ptr [rsp-64]{{1to16}}\n\
                 vpaddd zmm7, zmm7, dword ptr [rsp-64]{{1to16}}\nvpaddd zmm8, zmm8, dword ptr [rsp-64]{{1to16}}"
            ),
        );
        // Port sharing: 4 rotates + 4 adds. If rotates and adds use disjoint
        // pipes this runs at max(4*1, 4*0.5) = 4 cyc; fully shared 4 pipes -> 4.
        c.report_group(
            "mix zmm: 2 vprord + 4 vpaddd (group)",
            1,
            &probe!(
                "vprord zmm1, zmm1, 7\nvprord zmm2, zmm2, 7\n\
                 vpaddd zmm3, zmm3, zmm9\nvpaddd zmm4, zmm4, zmm9\nvpaddd zmm5, zmm5, zmm9\nvpaddd zmm6, zmm6, zmm9"
            ),
        );
        c.report_group(
            "mix zmm: 2 vprord + 2 vpaddd + 2 vpternlogd (group)",
            1,
            &probe!(
                "vprord zmm1, zmm1, 7\nvprord zmm2, zmm2, 7\n\
                 vpaddd zmm3, zmm3, zmm9\nvpaddd zmm4, zmm4, zmm9\n\
                 vpternlogd zmm5, zmm9, zmm10, 0x96\nvpternlogd zmm6, zmm9, zmm10, 0x96"
            ),
        );
        // One SHA-256 round + one schedule word worth of zmm ops, in the
        // measured kernel's proportions: rounds 6 rot / 4 tern / 7 add,
        // schedule 6 shift-or-rot / 2 tern / 3 add  =>  12 sh, 6 tern, 10 add.
        c.report_group(
            "mix zmm: 12 sh/rot + 6 tern + 10 add (=1 rnd+1 sched word)",
            1,
            &probe!(
                "vprord zmm1, zmm1, 7\nvprord zmm2, zmm2, 7\nvprord zmm3, zmm3, 7\nvprord zmm4, zmm4, 7\n\
                 vprord zmm5, zmm5, 7\nvprord zmm6, zmm6, 7\nvprord zmm7, zmm7, 7\nvprord zmm8, zmm8, 7\n\
                 vpsrld zmm11, zmm11, 3\nvpsrld zmm12, zmm12, 3\nvprord zmm13, zmm13, 7\nvprord zmm14, zmm14, 7\n\
                 vpternlogd zmm15, zmm9, zmm10, 0x96\nvpternlogd zmm16, zmm9, zmm10, 0x96\n\
                 vpternlogd zmm17, zmm9, zmm10, 0x96\nvpternlogd zmm18, zmm9, zmm10, 0x96\n\
                 vpternlogd zmm19, zmm9, zmm10, 0x96\nvpternlogd zmm20, zmm9, zmm10, 0x96\n\
                 vpaddd zmm21, zmm21, zmm9\nvpaddd zmm22, zmm22, zmm9\nvpaddd zmm23, zmm23, zmm9\nvpaddd zmm24, zmm24, zmm9\n\
                 vpaddd zmm25, zmm25, zmm9\nvpaddd zmm26, zmm26, zmm9\nvpaddd zmm27, zmm27, zmm9\nvpaddd zmm28, zmm28, zmm9\n\
                 vpaddd zmm29, zmm29, zmm9\nvpaddd zmm30, zmm30, zmm9"
            ),
        );
        c.report_group(
            "mix ymm: 12 sh/rot + 6 tern + 10 add (=1 rnd+1 sched word)",
            1,
            &probe!(
                "vprord ymm1, ymm1, 7\nvprord ymm2, ymm2, 7\nvprord ymm3, ymm3, 7\nvprord ymm4, ymm4, 7\n\
                 vprord ymm5, ymm5, 7\nvprord ymm6, ymm6, 7\nvprord ymm7, ymm7, 7\nvprord ymm8, ymm8, 7\n\
                 vpsrld ymm11, ymm11, 3\nvpsrld ymm12, ymm12, 3\nvprord ymm13, ymm13, 7\nvprord ymm14, ymm14, 7\n\
                 vpternlogd ymm15, ymm9, ymm10, 0x96\nvpternlogd ymm16, ymm9, ymm10, 0x96\n\
                 vpternlogd ymm17, ymm9, ymm10, 0x96\nvpternlogd ymm18, ymm9, ymm10, 0x96\n\
                 vpternlogd ymm19, ymm9, ymm10, 0x96\nvpternlogd ymm20, ymm9, ymm10, 0x96\n\
                 vpaddd ymm21, ymm21, ymm9\nvpaddd ymm22, ymm22, ymm9\nvpaddd ymm23, ymm23, ymm9\nvpaddd ymm24, ymm24, ymm9\n\
                 vpaddd ymm25, ymm25, ymm9\nvpaddd ymm26, ymm26, ymm9\nvpaddd ymm27, ymm27, ymm9\nvpaddd ymm28, ymm28, ymm9\n\
                 vpaddd ymm29, ymm29, ymm9\nvpaddd ymm30, ymm30, ymm9"
            ),
        );

        println!("\n--- shuffles (transposes) ---");
        c.report(
            "vpunpckldq zmm tp (8 chains)",
            8,
            &probe!(
                "vpunpckldq zmm1, zmm1, zmm9\nvpunpckldq zmm2, zmm2, zmm9\nvpunpckldq zmm3, zmm3, zmm9\nvpunpckldq zmm4, zmm4, zmm9\n\
                 vpunpckldq zmm5, zmm5, zmm9\nvpunpckldq zmm6, zmm6, zmm9\nvpunpckldq zmm7, zmm7, zmm9\nvpunpckldq zmm8, zmm8, zmm9"
            ),
        );
        c.report(
            "vshufi32x4 zmm tp (8 chains)",
            8,
            &probe!(
                "vshufi32x4 zmm1, zmm1, zmm9, 0x44\nvshufi32x4 zmm2, zmm2, zmm9, 0x44\nvshufi32x4 zmm3, zmm3, zmm9, 0x44\nvshufi32x4 zmm4, zmm4, zmm9, 0x44\n\
                 vshufi32x4 zmm5, zmm5, zmm9, 0x44\nvshufi32x4 zmm6, zmm6, zmm9, 0x44\nvshufi32x4 zmm7, zmm7, zmm9, 0x44\nvshufi32x4 zmm8, zmm8, zmm9, 0x44"
            ),
        );
        c.report(
            "vpunpckldq ymm tp (8 chains)",
            8,
            &probe!(
                "vpunpckldq ymm1, ymm1, ymm9\nvpunpckldq ymm2, ymm2, ymm9\nvpunpckldq ymm3, ymm3, ymm9\nvpunpckldq ymm4, ymm4, ymm9\n\
                 vpunpckldq ymm5, ymm5, ymm9\nvpunpckldq ymm6, ymm6, ymm9\nvpunpckldq ymm7, ymm7, ymm9\nvpunpckldq ymm8, ymm8, ymm9"
            ),
        );
        c.report(
            "vperm2i128 ymm tp (8 chains)",
            8,
            &probe!(
                "vperm2i128 ymm1, ymm1, ymm9, 0x20\nvperm2i128 ymm2, ymm2, ymm9, 0x20\nvperm2i128 ymm3, ymm3, ymm9, 0x20\nvperm2i128 ymm4, ymm4, ymm9, 0x20\n\
                 vperm2i128 ymm5, ymm5, ymm9, 0x20\nvperm2i128 ymm6, ymm6, ymm9, 0x20\nvperm2i128 ymm7, ymm7, ymm9, 0x20\nvperm2i128 ymm8, ymm8, ymm9, 0x20"
            ),
        );

        println!("\n--- SHA-NI ---");
        c.report(
            "sha256rnds2 lat (dst chain)",
            1,
            &probe!("sha256rnds2 xmm1, xmm2, xmm0"),
        );
        c.report(
            "sha256rnds2 lat (real ABEF/CDGH alternation)",
            2,
            &probe!("sha256rnds2 xmm1, xmm2, xmm0\nsha256rnds2 xmm2, xmm1, xmm0"),
        );
        c.report(
            "sha256rnds2 tp (2 chains)",
            2,
            &probe!("sha256rnds2 xmm1, xmm9, xmm0\nsha256rnds2 xmm2, xmm9, xmm0"),
        );
        c.report(
            "sha256rnds2 tp (4 chains)",
            4,
            &probe!(
                "sha256rnds2 xmm1, xmm9, xmm0\nsha256rnds2 xmm2, xmm9, xmm0\n\
                 sha256rnds2 xmm3, xmm9, xmm0\nsha256rnds2 xmm4, xmm9, xmm0"
            ),
        );
        c.report(
            "sha256rnds2 tp (8 chains)",
            8,
            &probe!(
                "sha256rnds2 xmm1, xmm9, xmm0\nsha256rnds2 xmm2, xmm9, xmm0\nsha256rnds2 xmm3, xmm9, xmm0\nsha256rnds2 xmm4, xmm9, xmm0\n\
                 sha256rnds2 xmm5, xmm9, xmm0\nsha256rnds2 xmm6, xmm9, xmm0\nsha256rnds2 xmm7, xmm9, xmm0\nsha256rnds2 xmm8, xmm9, xmm0"
            ),
        );
        c.report("sha256msg1 lat", 1, &probe!("sha256msg1 xmm1, xmm2"));
        c.report(
            "sha256msg1 tp (8 chains)",
            8,
            &probe!(
                "sha256msg1 xmm1, xmm9\nsha256msg1 xmm2, xmm9\nsha256msg1 xmm3, xmm9\nsha256msg1 xmm4, xmm9\n\
                 sha256msg1 xmm5, xmm9\nsha256msg1 xmm6, xmm9\nsha256msg1 xmm7, xmm9\nsha256msg1 xmm8, xmm9"
            ),
        );
        c.report("sha256msg2 lat", 1, &probe!("sha256msg2 xmm1, xmm2"));
        c.report(
            "sha256msg2 tp (8 chains)",
            8,
            &probe!(
                "sha256msg2 xmm1, xmm9\nsha256msg2 xmm2, xmm9\nsha256msg2 xmm3, xmm9\nsha256msg2 xmm4, xmm9\n\
                 sha256msg2 xmm5, xmm9\nsha256msg2 xmm6, xmm9\nsha256msg2 xmm7, xmm9\nsha256msg2 xmm8, xmm9"
            ),
        );
        c.report_group(
            "mix: 8 rnds2 + 8 vprord zmm (group)",
            1,
            &probe!(
                "sha256rnds2 xmm1, xmm9, xmm0\nvprord zmm16, zmm16, 7\nsha256rnds2 xmm2, xmm9, xmm0\nvprord zmm17, zmm17, 7\n\
                 sha256rnds2 xmm3, xmm9, xmm0\nvprord zmm18, zmm18, 7\nsha256rnds2 xmm4, xmm9, xmm0\nvprord zmm19, zmm19, 7\n\
                 sha256rnds2 xmm5, xmm9, xmm0\nvprord zmm20, zmm20, 7\nsha256rnds2 xmm6, xmm9, xmm0\nvprord zmm21, zmm21, 7\n\
                 sha256rnds2 xmm7, xmm9, xmm0\nvprord zmm22, zmm22, 7\nsha256rnds2 xmm8, xmm9, xmm0\nvprord zmm23, zmm23, 7"
            ),
        );
        c.report_group(
            "mix: 8 rnds2 + 16 vpaddd zmm (group)",
            1,
            &probe!(
                "sha256rnds2 xmm1, xmm9, xmm0\nvpaddd zmm16, zmm16, zmm9\nvpaddd zmm24, zmm24, zmm9\n\
                 sha256rnds2 xmm2, xmm9, xmm0\nvpaddd zmm17, zmm17, zmm9\nvpaddd zmm25, zmm25, zmm9\n\
                 sha256rnds2 xmm3, xmm9, xmm0\nvpaddd zmm18, zmm18, zmm9\nvpaddd zmm26, zmm26, zmm9\n\
                 sha256rnds2 xmm4, xmm9, xmm0\nvpaddd zmm19, zmm19, zmm9\nvpaddd zmm27, zmm27, zmm9\n\
                 sha256rnds2 xmm5, xmm9, xmm0\nvpaddd zmm20, zmm20, zmm9\nvpaddd zmm28, zmm28, zmm9\n\
                 sha256rnds2 xmm6, xmm9, xmm0\nvpaddd zmm21, zmm21, zmm9\nvpaddd zmm29, zmm29, zmm9\n\
                 sha256rnds2 xmm7, xmm9, xmm0\nvpaddd zmm22, zmm22, zmm9\nvpaddd zmm30, zmm30, zmm9\n\
                 sha256rnds2 xmm8, xmm9, xmm0\nvpaddd zmm23, zmm23, zmm9\nvpaddd zmm31, zmm31, zmm9"
            ),
        );
        c.report_group(
            "mix: 8 rnds2 + 28-op zmm round mix (group)",
            1,
            &probe!(
                "sha256rnds2 xmm1, xmm9, xmm0\nvprord zmm16, zmm16, 7\nvprord zmm17, zmm17, 7\nvprord zmm18, zmm18, 7\n\
                 sha256rnds2 xmm2, xmm9, xmm0\nvprord zmm19, zmm19, 7\nvprord zmm20, zmm20, 7\nvprord zmm21, zmm21, 7\n\
                 sha256rnds2 xmm3, xmm9, xmm0\nvprord zmm22, zmm22, 7\nvprord zmm23, zmm23, 7\nvpsrld zmm11, zmm11, 3\n\
                 sha256rnds2 xmm4, xmm9, xmm0\nvpsrld zmm12, zmm12, 3\nvprord zmm13, zmm13, 7\nvprord zmm14, zmm14, 7\n\
                 vpternlogd zmm15, zmm9, zmm10, 0x96\nvpternlogd zmm24, zmm9, zmm10, 0x96\n\
                 vpternlogd zmm25, zmm9, zmm10, 0x96\nvpternlogd zmm26, zmm9, zmm10, 0x96\n\
                 sha256rnds2 xmm5, xmm9, xmm0\nvpternlogd zmm27, zmm9, zmm10, 0x96\nvpternlogd zmm28, zmm9, zmm10, 0x96\n\
                 vpaddd zmm29, zmm29, zmm9\nvpaddd zmm30, zmm30, zmm9\nvpaddd zmm31, zmm31, zmm9\n\
                 sha256rnds2 xmm6, xmm9, xmm0\nvpaddd zmm29, zmm29, zmm9\nvpaddd zmm30, zmm30, zmm9\nvpaddd zmm31, zmm31, zmm9\n\
                 sha256rnds2 xmm7, xmm9, xmm0\nvpaddd zmm29, zmm29, zmm9\nvpaddd zmm30, zmm30, zmm9\nvpaddd zmm31, zmm31, zmm9\n\
                 sha256rnds2 xmm8, xmm9, xmm0\nvpaddd zmm16, zmm16, zmm9"
            ),
        );
        c.report_group(
            "  (same 28-op zmm round mix alone, for reference)",
            1,
            &probe!(
                "vprord zmm16, zmm16, 7\nvprord zmm17, zmm17, 7\nvprord zmm18, zmm18, 7\n\
                 vprord zmm19, zmm19, 7\nvprord zmm20, zmm20, 7\nvprord zmm21, zmm21, 7\n\
                 vprord zmm22, zmm22, 7\nvprord zmm23, zmm23, 7\nvpsrld zmm11, zmm11, 3\n\
                 vpsrld zmm12, zmm12, 3\nvprord zmm13, zmm13, 7\nvprord zmm14, zmm14, 7\n\
                 vpternlogd zmm15, zmm9, zmm10, 0x96\nvpternlogd zmm24, zmm9, zmm10, 0x96\n\
                 vpternlogd zmm25, zmm9, zmm10, 0x96\nvpternlogd zmm26, zmm9, zmm10, 0x96\n\
                 vpternlogd zmm27, zmm9, zmm10, 0x96\nvpternlogd zmm28, zmm9, zmm10, 0x96\n\
                 vpaddd zmm29, zmm29, zmm9\nvpaddd zmm30, zmm30, zmm9\nvpaddd zmm31, zmm31, zmm9\n\
                 vpaddd zmm29, zmm29, zmm9\nvpaddd zmm30, zmm30, zmm9\nvpaddd zmm31, zmm31, zmm9\n\
                 vpaddd zmm29, zmm29, zmm9\nvpaddd zmm30, zmm30, zmm9\nvpaddd zmm31, zmm31, zmm9\n\
                 vpaddd zmm16, zmm16, zmm9"
            ),
        );
        c.report_group(
            "mix: 4 rnds2 + 2 msg1 + 2 msg2 + 2 paddd xmm + 2 pshufd (group)",
            1,
            &probe!(
                "sha256rnds2 xmm1, xmm9, xmm0\nsha256msg1 xmm5, xmm9\nsha256rnds2 xmm2, xmm9, xmm0\nsha256msg2 xmm6, xmm9\n\
                 sha256rnds2 xmm3, xmm9, xmm0\nsha256msg1 xmm7, xmm9\nsha256rnds2 xmm4, xmm9, xmm0\nsha256msg2 xmm8, xmm9\n\
                 paddd xmm10, xmm9\npaddd xmm11, xmm9\npshufd xmm12, xmm9, 0x0e\npshufd xmm13, xmm9, 0x0e"
            ),
        );
        c.report_group(
            "mix: 4 rnds2 + 4 msg2 (group)",
            1,
            &probe!(
                "sha256rnds2 xmm1, xmm9, xmm0\nsha256msg2 xmm5, xmm9\nsha256rnds2 xmm2, xmm9, xmm0\nsha256msg2 xmm6, xmm9\n\
                 sha256rnds2 xmm3, xmm9, xmm0\nsha256msg2 xmm7, xmm9\nsha256rnds2 xmm4, xmm9, xmm0\nsha256msg2 xmm8, xmm9"
            ),
        );
        c.report_group(
            "mix: 4 rnds2 + 4 msg1 (group)",
            1,
            &probe!(
                "sha256rnds2 xmm1, xmm9, xmm0\nsha256msg1 xmm5, xmm9\nsha256rnds2 xmm2, xmm9, xmm0\nsha256msg1 xmm6, xmm9\n\
                 sha256rnds2 xmm3, xmm9, xmm0\nsha256msg1 xmm7, xmm9\nsha256rnds2 xmm4, xmm9, xmm0\nsha256msg1 xmm8, xmm9"
            ),
        );
        c.report_group(
            "mix: 4 rnds2 + 4 pshufd + 4 paddd + 2 palignr (group)",
            1,
            &probe!(
                "sha256rnds2 xmm1, xmm9, xmm0\npshufd xmm5, xmm9, 0x0e\npaddd xmm10, xmm9\n\
                 sha256rnds2 xmm2, xmm9, xmm0\npshufd xmm6, xmm9, 0x0e\npaddd xmm11, xmm9\npalignr xmm14, xmm9, 4\n\
                 sha256rnds2 xmm3, xmm9, xmm0\npshufd xmm7, xmm9, 0x0e\npaddd xmm12, xmm9\n\
                 sha256rnds2 xmm4, xmm9, xmm0\npshufd xmm8, xmm9, 0x0e\npaddd xmm13, xmm9\npalignr xmm15, xmm9, 4"
            ),
        );
        c.report_group(
            "mix: 4 msg2 + 4 vprord zmm (group)",
            1,
            &probe!(
                "sha256msg2 xmm1, xmm9\nvprord zmm16, zmm16, 7\nsha256msg2 xmm2, xmm9\nvprord zmm17, zmm17, 7\n\
                 sha256msg2 xmm3, xmm9\nvprord zmm18, zmm18, 7\nsha256msg2 xmm4, xmm9\nvprord zmm19, zmm19, 7"
            ),
        );
        c.report_group(
            "mix: 8 rnds2 + 8 vprord ymm (group)",
            1,
            &probe!(
                "sha256rnds2 xmm1, xmm9, xmm0\nvprord ymm16, ymm16, 7\nsha256rnds2 xmm2, xmm9, xmm0\nvprord ymm17, ymm17, 7\n\
                 sha256rnds2 xmm3, xmm9, xmm0\nvprord ymm18, ymm18, 7\nsha256rnds2 xmm4, xmm9, xmm0\nvprord ymm19, ymm19, 7\n\
                 sha256rnds2 xmm5, xmm9, xmm0\nvprord ymm20, ymm20, 7\nsha256rnds2 xmm6, xmm9, xmm0\nvprord ymm21, ymm21, 7\n\
                 sha256rnds2 xmm7, xmm9, xmm0\nvprord ymm22, ymm22, 7\nsha256rnds2 xmm8, xmm9, xmm0\nvprord ymm23, ymm23, 7"
            ),
        );
        c.report_group(
            "mix: 8 rnds2 + 16 vpternlogd zmm (group)",
            1,
            &probe!(
                "sha256rnds2 xmm1, xmm9, xmm0\nvpternlogd zmm16, zmm9, zmm10, 0x96\nvpternlogd zmm24, zmm9, zmm10, 0x96\n\
                 sha256rnds2 xmm2, xmm9, xmm0\nvpternlogd zmm17, zmm9, zmm10, 0x96\nvpternlogd zmm25, zmm9, zmm10, 0x96\n\
                 sha256rnds2 xmm3, xmm9, xmm0\nvpternlogd zmm18, zmm9, zmm10, 0x96\nvpternlogd zmm26, zmm9, zmm10, 0x96\n\
                 sha256rnds2 xmm4, xmm9, xmm0\nvpternlogd zmm19, zmm9, zmm10, 0x96\nvpternlogd zmm27, zmm9, zmm10, 0x96\n\
                 sha256rnds2 xmm5, xmm9, xmm0\nvpternlogd zmm20, zmm9, zmm10, 0x96\nvpternlogd zmm28, zmm9, zmm10, 0x96\n\
                 sha256rnds2 xmm6, xmm9, xmm0\nvpternlogd zmm21, zmm9, zmm10, 0x96\nvpternlogd zmm29, zmm9, zmm10, 0x96\n\
                 sha256rnds2 xmm7, xmm9, xmm0\nvpternlogd zmm22, zmm9, zmm10, 0x96\nvpternlogd zmm30, zmm9, zmm10, 0x96\n\
                 sha256rnds2 xmm8, xmm9, xmm0\nvpternlogd zmm23, zmm9, zmm10, 0x96\nvpternlogd zmm31, zmm9, zmm10, 0x96"
            ),
        );
        c.report("vprord ymm lat", 1, &probe!("vprord ymm1, ymm1, 7"));
        c.report(
            "vpternlogd ymm lat",
            1,
            &probe!("vpternlogd ymm1, ymm2, ymm3, 0x96"),
        );

        println!("\n--- gather / scatter (alternative to transposes) ---");
        let buf = [0u32; 4096];
        let idx: [u32; 16] = core::array::from_fn(|i| (i * 16) as u32);
        macro_rules! mem_probe {
            ($body:literal) => {
                |n: u64| unsafe {
                    asm!(
                        "vmovdqu32 zmm2, [rsi]",
                        "vmovdqu32 ymm4, [rsi]",
                        "2:",
                        ".rept 16",
                        $body,
                        ".endr",
                        "dec r11",
                        "jnz 2b",
                        inout("r11") n => _,
                        in("rdi") buf.as_ptr(),
                        in("rsi") idx.as_ptr(),
                        clobber_abi("C"),
                        options(nostack),
                    )
                }
            };
        }
        c.report(
            "vpgatherdd zmm tp (indep)",
            2,
            &mem_probe!(
                "kxnorw k1, k1, k1\nvpgatherdd zmm1{{k1}}, [rdi + zmm2*4]\n\
                 kxnorw k2, k2, k2\nvpgatherdd zmm3{{k2}}, [rdi + zmm2*4]"
            ),
        );
        c.report(
            "vpgatherdd ymm tp (indep)",
            2,
            &mem_probe!(
                "kxnorw k1, k1, k1\nvpgatherdd ymm1{{k1}}, [rdi + ymm4*4]\n\
                 kxnorw k2, k2, k2\nvpgatherdd ymm3{{k2}}, [rdi + ymm4*4]"
            ),
        );
        c.report(
            "vpscatterdd zmm tp",
            1,
            &mem_probe!("kxnorw k1, k1, k1\nvpscatterdd [rdi + zmm2*4]{{k1}}, zmm5"),
        );
        c.report_group(
            "mix: 1 vpgatherdd zmm + 28-op zmm round mix (group)",
            1,
            &mem_probe!(
                "kxnorw k1, k1, k1\nvpgatherdd zmm1{{k1}}, [rdi + zmm2*4]\n\
                 vprord zmm16, zmm16, 7\nvprord zmm17, zmm17, 7\nvprord zmm18, zmm18, 7\n\
                 vprord zmm19, zmm19, 7\nvprord zmm20, zmm20, 7\nvprord zmm21, zmm21, 7\n\
                 vprord zmm22, zmm22, 7\nvprord zmm23, zmm23, 7\nvpsrld zmm11, zmm11, 3\n\
                 vpsrld zmm12, zmm12, 3\nvprord zmm13, zmm13, 7\nvprord zmm14, zmm14, 7\n\
                 vpternlogd zmm15, zmm9, zmm10, 0x96\nvpternlogd zmm24, zmm9, zmm10, 0x96\n\
                 vpternlogd zmm25, zmm9, zmm10, 0x96\nvpternlogd zmm26, zmm9, zmm10, 0x96\n\
                 vpternlogd zmm27, zmm9, zmm10, 0x96\nvpternlogd zmm28, zmm9, zmm10, 0x96\n\
                 vpaddd zmm29, zmm29, zmm9\nvpaddd zmm30, zmm30, zmm9\nvpaddd zmm31, zmm31, zmm9\n\
                 vpaddd zmm29, zmm29, zmm9\nvpaddd zmm30, zmm30, zmm9\nvpaddd zmm31, zmm31, zmm9\n\
                 vpaddd zmm29, zmm29, zmm9\nvpaddd zmm30, zmm30, zmm9\nvpaddd zmm31, zmm31, zmm9\n\
                 vpaddd zmm16, zmm16, zmm9"
            ),
        );
        c.report_group(
            "mix: 2 vpunpckldq zmm + 28-op zmm round mix (group)",
            1,
            &mem_probe!(
                "vpunpckldq zmm1, zmm1, zmm9\nvpunpckldq zmm3, zmm3, zmm9\n\
                 vprord zmm16, zmm16, 7\nvprord zmm17, zmm17, 7\nvprord zmm18, zmm18, 7\n\
                 vprord zmm19, zmm19, 7\nvprord zmm20, zmm20, 7\nvprord zmm21, zmm21, 7\n\
                 vprord zmm22, zmm22, 7\nvprord zmm23, zmm23, 7\nvpsrld zmm11, zmm11, 3\n\
                 vpsrld zmm12, zmm12, 3\nvprord zmm13, zmm13, 7\nvprord zmm14, zmm14, 7\n\
                 vpternlogd zmm15, zmm9, zmm10, 0x96\nvpternlogd zmm24, zmm9, zmm10, 0x96\n\
                 vpternlogd zmm25, zmm9, zmm10, 0x96\nvpternlogd zmm26, zmm9, zmm10, 0x96\n\
                 vpternlogd zmm27, zmm9, zmm10, 0x96\nvpternlogd zmm28, zmm9, zmm10, 0x96\n\
                 vpaddd zmm29, zmm29, zmm9\nvpaddd zmm30, zmm30, zmm9\nvpaddd zmm31, zmm31, zmm9\n\
                 vpaddd zmm29, zmm29, zmm9\nvpaddd zmm30, zmm30, zmm9\nvpaddd zmm31, zmm31, zmm9\n\
                 vpaddd zmm29, zmm29, zmm9\nvpaddd zmm30, zmm30, zmm9\nvpaddd zmm31, zmm31, zmm9\n\
                 vpaddd zmm16, zmm16, zmm9"
            ),
        );

        println!("\n--- register moves ---");
        c.report(
            "vmovdqa64 zmm, zmm tp (independent)",
            8,
            &probe!(
                "vmovdqa64 zmm1, zmm9\nvmovdqa64 zmm2, zmm9\nvmovdqa64 zmm3, zmm9\nvmovdqa64 zmm4, zmm9\n\
                 vmovdqa64 zmm5, zmm9\nvmovdqa64 zmm6, zmm9\nvmovdqa64 zmm7, zmm9\nvmovdqa64 zmm8, zmm9"
            ),
        );
        c.report(
            "vmovdqa64 zmm chain (mov elim => ~0 lat)",
            2,
            &probe!("vmovdqa64 zmm1, zmm2\nvmovdqa64 zmm2, zmm1"),
        );
        c.report(
            "vmovdqa ymm chain",
            2,
            &probe!("vmovdqa ymm1, ymm2\nvmovdqa ymm2, ymm1"),
        );
        c.report_group(
            "mix: 28-op zmm round mix + 4 vmovdqa64 (group)",
            1,
            &probe!(
                "vprord zmm16, zmm16, 7\nvprord zmm17, zmm17, 7\nvprord zmm18, zmm18, 7\n\
                 vprord zmm19, zmm19, 7\nvprord zmm20, zmm20, 7\nvprord zmm21, zmm21, 7\n\
                 vprord zmm22, zmm22, 7\nvprord zmm23, zmm23, 7\nvpsrld zmm11, zmm11, 3\n\
                 vpsrld zmm12, zmm12, 3\nvprord zmm13, zmm13, 7\nvprord zmm14, zmm14, 7\n\
                 vpternlogd zmm15, zmm9, zmm10, 0x96\nvpternlogd zmm24, zmm9, zmm10, 0x96\n\
                 vpternlogd zmm25, zmm9, zmm10, 0x96\nvpternlogd zmm26, zmm9, zmm10, 0x96\n\
                 vpternlogd zmm27, zmm9, zmm10, 0x96\nvpternlogd zmm28, zmm9, zmm10, 0x96\n\
                 vpaddd zmm29, zmm29, zmm9\nvpaddd zmm30, zmm30, zmm9\nvpaddd zmm31, zmm31, zmm9\n\
                 vpaddd zmm29, zmm29, zmm9\nvpaddd zmm30, zmm30, zmm9\nvpaddd zmm31, zmm31, zmm9\n\
                 vpaddd zmm29, zmm29, zmm9\nvpaddd zmm30, zmm30, zmm9\nvpaddd zmm31, zmm31, zmm9\n\
                 vpaddd zmm16, zmm16, zmm9\nvmovdqa64 zmm1, zmm9\nvmovdqa64 zmm2, zmm9\nvmovdqa64 zmm3, zmm9\nvmovdqa64 zmm4, zmm9"
            ),
        );
        c.report_group(
            "mix: 28-op ymm round mix + 4 vmovdqa (group)",
            1,
            &probe!(
                "vprord ymm16, ymm16, 7\nvprord ymm17, ymm17, 7\nvprord ymm18, ymm18, 7\n\
                 vprord ymm19, ymm19, 7\nvprord ymm20, ymm20, 7\nvprord ymm21, ymm21, 7\n\
                 vprord ymm22, ymm22, 7\nvprord ymm23, ymm23, 7\nvpsrld ymm11, ymm11, 3\n\
                 vpsrld ymm12, ymm12, 3\nvprord ymm13, ymm13, 7\nvprord ymm14, ymm14, 7\n\
                 vpternlogd ymm15, ymm9, ymm10, 0x96\nvpternlogd ymm24, ymm9, ymm10, 0x96\n\
                 vpternlogd ymm25, ymm9, ymm10, 0x96\nvpternlogd ymm26, ymm9, ymm10, 0x96\n\
                 vpternlogd ymm27, ymm9, ymm10, 0x96\nvpternlogd ymm28, ymm9, ymm10, 0x96\n\
                 vpaddd ymm29, ymm29, ymm9\nvpaddd ymm30, ymm30, ymm9\nvpaddd ymm31, ymm31, ymm9\n\
                 vpaddd ymm29, ymm29, ymm9\nvpaddd ymm30, ymm30, ymm9\nvpaddd ymm31, ymm31, ymm9\n\
                 vpaddd ymm29, ymm29, ymm9\nvpaddd ymm30, ymm30, ymm9\nvpaddd ymm31, ymm31, ymm9\n\
                 vpaddd ymm16, ymm16, ymm9\nvmovdqa ymm1, ymm9\nvmovdqa ymm2, ymm9\nvmovdqa ymm3, ymm9\nvmovdqa ymm4, ymm9"
            ),
        );

        println!("\n--- alternative rotate instructions (zmm) ---");
        c.report("vpshldd zmm (rotate via concat-shift) tp", 8, &probe!("vpshldd zmm1, zmm1, zmm1, 7\nvpshldd zmm2, zmm2, zmm2, 7\nvpshldd zmm3, zmm3, zmm3, 7\nvpshldd zmm4, zmm4, zmm4, 7\nvpshldd zmm5, zmm5, zmm5, 7\nvpshldd zmm6, zmm6, zmm6, 7\nvpshldd zmm7, zmm7, zmm7, 7\nvpshldd zmm8, zmm8, zmm8, 7"));
        c.report("vprolvd zmm (variable rotate) tp", 8, &probe!("vprolvd zmm1, zmm1, zmm9\nvprolvd zmm2, zmm2, zmm9\nvprolvd zmm3, zmm3, zmm9\nvprolvd zmm4, zmm4, zmm9\nvprolvd zmm5, zmm5, zmm9\nvprolvd zmm6, zmm6, zmm9\nvprolvd zmm7, zmm7, zmm9\nvprolvd zmm8, zmm8, zmm9"));
        c.report("vpmultishiftqb zmm tp", 8, &probe!("vpmultishiftqb zmm1, zmm9, zmm1\nvpmultishiftqb zmm2, zmm9, zmm2\nvpmultishiftqb zmm3, zmm9, zmm3\nvpmultishiftqb zmm4, zmm9, zmm4\nvpmultishiftqb zmm5, zmm9, zmm5\nvpmultishiftqb zmm6, zmm9, zmm6\nvpmultishiftqb zmm7, zmm9, zmm7\nvpmultishiftqb zmm8, zmm9, zmm8"));
        c.report("vpsllvd zmm tp", 8, &probe!("vpsllvd zmm1, zmm1, zmm9\nvpsllvd zmm2, zmm2, zmm9\nvpsllvd zmm3, zmm3, zmm9\nvpsllvd zmm4, zmm4, zmm9\nvpsllvd zmm5, zmm5, zmm9\nvpsllvd zmm6, zmm6, zmm9\nvpsllvd zmm7, zmm7, zmm9\nvpsllvd zmm8, zmm8, zmm9"));
        c.report("vpshufb zmm tp", 8, &probe!("vpshufb zmm1, zmm1, zmm9\nvpshufb zmm2, zmm2, zmm9\nvpshufb zmm3, zmm3, zmm9\nvpshufb zmm4, zmm4, zmm9\nvpshufb zmm5, zmm5, zmm9\nvpshufb zmm6, zmm6, zmm9\nvpshufb zmm7, zmm7, zmm9\nvpshufb zmm8, zmm8, zmm9"));
        c.report_group(
            "mix: 4 vprord + 4 vpshldd zmm (group)",
            1,
            &probe!("vprord zmm1, zmm1, 7\nvpshldd zmm2, zmm2, zmm2, 7\nvprord zmm3, zmm3, 7\nvpshldd zmm4, zmm4, zmm4, 7\n\
                     vprord zmm5, zmm5, 7\nvpshldd zmm6, zmm6, zmm6, 7\nvprord zmm7, zmm7, 7\nvpshldd zmm8, zmm8, zmm8, 7"),
        );
        c.report_group(
            "mix: 4 vprord + 4 vpmultishiftqb zmm (group)",
            1,
            &probe!("vprord zmm1, zmm1, 7\nvpmultishiftqb zmm2, zmm9, zmm2\nvprord zmm3, zmm3, 7\nvpmultishiftqb zmm4, zmm9, zmm4\n\
                     vprord zmm5, zmm5, 7\nvpmultishiftqb zmm6, zmm9, zmm6\nvprord zmm7, zmm7, 7\nvpmultishiftqb zmm8, zmm9, zmm8"),
        );
        c.report_group(
            "mix: 4 vprord + 4 vpshufb zmm (group)",
            1,
            &probe!("vprord zmm1, zmm1, 7\nvpshufb zmm2, zmm2, zmm9\nvprord zmm3, zmm3, 7\nvpshufb zmm4, zmm4, zmm9\n\
                     vprord zmm5, zmm5, 7\nvpshufb zmm6, zmm6, zmm9\nvprord zmm7, zmm7, 7\nvpshufb zmm8, zmm8, zmm9"),
        );
        c.report("vpshldd zmm lat", 1, &probe!("vpshldd zmm1, zmm1, zmm1, 7"));
        c.report(
            "vpmultishiftqb zmm lat",
            1,
            &probe!("vpmultishiftqb zmm1, zmm9, zmm1"),
        );

        println!("\n--- load/store-side transposition helpers (zmm) ---");
        macro_rules! mp {
            ($name:literal, $n:literal, $body:literal) => {
                c.report($name, $n, &mem_probe!($body));
            };
        }
        mp!(
            "vinserti32x4 zmm, zmm, m128 tp",
            4,
            "vinserti32x4 zmm1, zmm1, xmmword ptr [rdi], 1\nvinserti32x4 zmm3, zmm3, xmmword ptr [rdi+64], 2\n\
             vinserti32x4 zmm5, zmm5, xmmword ptr [rdi+128], 3\nvinserti32x4 zmm6, zmm6, xmmword ptr [rdi+192], 1"
        );
        mp!(
            "vbroadcasti32x4 zmm, m128 tp",
            4,
            "vbroadcasti32x4 zmm1, xmmword ptr [rdi]\nvbroadcasti32x4 zmm3, xmmword ptr [rdi+64]\n\
             vbroadcasti32x4 zmm5, xmmword ptr [rdi+128]\nvbroadcasti32x4 zmm6, xmmword ptr [rdi+192]"
        );
        mp!(
            "vpblendmd zmm{{k}} tp",
            4,
            "vpblendmd zmm1{{k1}}, zmm1, zmm9\nvpblendmd zmm3{{k1}}, zmm3, zmm9\nvpblendmd zmm5{{k1}}, zmm5, zmm9\nvpblendmd zmm6{{k1}}, zmm6, zmm9"
        );
        mp!(
            "vextracti32x4 m128, zmm tp",
            4,
            "vextracti32x4 xmmword ptr [rdi], zmm9, 1\nvextracti32x4 xmmword ptr [rdi+64], zmm9, 2\n\
             vextracti32x4 xmmword ptr [rdi+128], zmm9, 3\nvextracti32x4 xmmword ptr [rdi+192], zmm9, 1"
        );
        mp!(
            "vmovdqu32 m512, zmm (store) tp",
            4,
            "vmovdqu32 zmmword ptr [rdi], zmm9\nvmovdqu32 zmmword ptr [rdi+64], zmm9\n\
             vmovdqu32 zmmword ptr [rdi+128], zmm9\nvmovdqu32 zmmword ptr [rdi+192], zmm9"
        );
        mp!(
            "vmovdqu32 xmm store tp",
            4,
            "vmovdqu32 xmmword ptr [rdi], xmm9\nvmovdqu32 xmmword ptr [rdi+64], xmm9\n\
             vmovdqu32 xmmword ptr [rdi+128], xmm9\nvmovdqu32 xmmword ptr [rdi+192], xmm9"
        );
        macro_rules! mg {
            ($name:literal, $body:literal) => {
                c.report_group($name, 1, &mem_probe!($body));
            };
        }
        mg!(
            "mix: 4 vinserti32x4(mem) + 4 vprord zmm",
            "vinserti32x4 zmm1, zmm1, xmmword ptr [rdi], 1\nvprord zmm16, zmm16, 7\nvinserti32x4 zmm3, zmm3, xmmword ptr [rdi+64], 2\nvprord zmm17, zmm17, 7\n\
             vinserti32x4 zmm5, zmm5, xmmword ptr [rdi+128], 3\nvprord zmm18, zmm18, 7\nvinserti32x4 zmm6, zmm6, xmmword ptr [rdi+192], 1\nvprord zmm19, zmm19, 7"
        );
        mg!(
            "mix: 4 vbroadcasti32x4 + 4 vprord zmm",
            "vbroadcasti32x4 zmm1, xmmword ptr [rdi]\nvprord zmm16, zmm16, 7\nvbroadcasti32x4 zmm3, xmmword ptr [rdi+64]\nvprord zmm17, zmm17, 7\n\
             vbroadcasti32x4 zmm5, xmmword ptr [rdi+128]\nvprord zmm18, zmm18, 7\nvbroadcasti32x4 zmm6, xmmword ptr [rdi+192]\nvprord zmm19, zmm19, 7"
        );
        mg!(
            "mix: 4 vpblendmd + 4 vprord zmm",
            "vpblendmd zmm1{{k1}}, zmm1, zmm9\nvprord zmm16, zmm16, 7\nvpblendmd zmm3{{k1}}, zmm3, zmm9\nvprord zmm17, zmm17, 7\n\
             vpblendmd zmm5{{k1}}, zmm5, zmm9\nvprord zmm18, zmm18, 7\nvpblendmd zmm6{{k1}}, zmm6, zmm9\nvprord zmm19, zmm19, 7"
        );
        mg!(
            "mix: 4 vextracti32x4(mem) + 4 vprord zmm",
            "vextracti32x4 xmmword ptr [rdi], zmm9, 1\nvprord zmm16, zmm16, 7\nvextracti32x4 xmmword ptr [rdi+64], zmm9, 2\nvprord zmm17, zmm17, 7\n\
             vextracti32x4 xmmword ptr [rdi+128], zmm9, 3\nvprord zmm18, zmm18, 7\nvextracti32x4 xmmword ptr [rdi+192], zmm9, 1\nvprord zmm19, zmm19, 7"
        );
        mg!(
            "mix: 4 vpunpckldq + 4 vprord zmm",
            "vpunpckldq zmm1, zmm1, zmm9\nvprord zmm16, zmm16, 7\nvpunpckldq zmm3, zmm3, zmm9\nvprord zmm17, zmm17, 7\n\
             vpunpckldq zmm5, zmm5, zmm9\nvprord zmm18, zmm18, 7\nvpunpckldq zmm6, zmm6, zmm9\nvprord zmm19, zmm19, 7"
        );
        mg!(
            "mix: 4 vshufi32x4 + 4 vprord zmm",
            "vshufi32x4 zmm1, zmm1, zmm9, 0x44\nvprord zmm16, zmm16, 7\nvshufi32x4 zmm3, zmm3, zmm9, 0x44\nvprord zmm17, zmm17, 7\n\
             vshufi32x4 zmm5, zmm5, zmm9, 0x44\nvprord zmm18, zmm18, 7\nvshufi32x4 zmm6, zmm6, zmm9, 0x44\nvprord zmm19, zmm19, 7"
        );
        println!("\n--- round chain (asm) ---");
        c.report_group("round chain zmm llvm (cyc/round, 8 rounds per rept)", 8, &probe!("vprord zmm24, zmm20, 6\nvprord zmm25, zmm20, 11\nvprord zmm26, zmm20, 25\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvmovdqa64 zmm27, zmm20\nvpternlogd zmm27, zmm21, zmm22, 0xca\nvpaddd zmm23, zmm23, zmm31\nvpaddd zmm23, zmm23, zmm27\nvpaddd zmm23, zmm23, zmm26\nvpaddd zmm19, zmm19, zmm23\nvprord zmm24, zmm16, 2\nvprord zmm25, zmm16, 13\nvprord zmm28, zmm16, 22\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvmovdqa64 zmm29, zmm16\nvpternlogd zmm29, zmm17, zmm18, 0xe8\nvpaddd zmm29, zmm29, zmm28\nvpaddd zmm23, zmm23, zmm29\nvprord zmm24, zmm19, 6\nvprord zmm25, zmm19, 11\nvprord zmm26, zmm19, 25\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvmovdqa64 zmm27, zmm19\nvpternlogd zmm27, zmm20, zmm21, 0xca\nvpaddd zmm22, zmm22, zmm31\nvpaddd zmm22, zmm22, zmm27\nvpaddd zmm22, zmm22, zmm26\nvpaddd zmm18, zmm18, zmm22\nvprord zmm24, zmm23, 2\nvprord zmm25, zmm23, 13\nvprord zmm28, zmm23, 22\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvmovdqa64 zmm29, zmm23\nvpternlogd zmm29, zmm16, zmm17, 0xe8\nvpaddd zmm29, zmm29, zmm28\nvpaddd zmm22, zmm22, zmm29\nvprord zmm24, zmm18, 6\nvprord zmm25, zmm18, 11\nvprord zmm26, zmm18, 25\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvmovdqa64 zmm27, zmm18\nvpternlogd zmm27, zmm19, zmm20, 0xca\nvpaddd zmm21, zmm21, zmm31\nvpaddd zmm21, zmm21, zmm27\nvpaddd zmm21, zmm21, zmm26\nvpaddd zmm17, zmm17, zmm21\nvprord zmm24, zmm22, 2\nvprord zmm25, zmm22, 13\nvprord zmm28, zmm22, 22\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvmovdqa64 zmm29, zmm22\nvpternlogd zmm29, zmm23, zmm16, 0xe8\nvpaddd zmm29, zmm29, zmm28\nvpaddd zmm21, zmm21, zmm29\nvprord zmm24, zmm17, 6\nvprord zmm25, zmm17, 11\nvprord zmm26, zmm17, 25\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvmovdqa64 zmm27, zmm17\nvpternlogd zmm27, zmm18, zmm19, 0xca\nvpaddd zmm20, zmm20, zmm31\nvpaddd zmm20, zmm20, zmm27\nvpaddd zmm20, zmm20, zmm26\nvpaddd zmm16, zmm16, zmm20\nvprord zmm24, zmm21, 2\nvprord zmm25, zmm21, 13\nvprord zmm28, zmm21, 22\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvmovdqa64 zmm29, zmm21\nvpternlogd zmm29, zmm22, zmm23, 0xe8\nvpaddd zmm29, zmm29, zmm28\nvpaddd zmm20, zmm20, zmm29\nvprord zmm24, zmm16, 6\nvprord zmm25, zmm16, 11\nvprord zmm26, zmm16, 25\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvmovdqa64 zmm27, zmm16\nvpternlogd zmm27, zmm17, zmm18, 0xca\nvpaddd zmm19, zmm19, zmm31\nvpaddd zmm19, zmm19, zmm27\nvpaddd zmm19, zmm19, zmm26\nvpaddd zmm23, zmm23, zmm19\nvprord zmm24, zmm20, 2\nvprord zmm25, zmm20, 13\nvprord zmm28, zmm20, 22\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvmovdqa64 zmm29, zmm20\nvpternlogd zmm29, zmm21, zmm22, 0xe8\nvpaddd zmm29, zmm29, zmm28\nvpaddd zmm19, zmm19, zmm29\nvprord zmm24, zmm23, 6\nvprord zmm25, zmm23, 11\nvprord zmm26, zmm23, 25\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvmovdqa64 zmm27, zmm23\nvpternlogd zmm27, zmm16, zmm17, 0xca\nvpaddd zmm18, zmm18, zmm31\nvpaddd zmm18, zmm18, zmm27\nvpaddd zmm18, zmm18, zmm26\nvpaddd zmm22, zmm22, zmm18\nvprord zmm24, zmm19, 2\nvprord zmm25, zmm19, 13\nvprord zmm28, zmm19, 22\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvmovdqa64 zmm29, zmm19\nvpternlogd zmm29, zmm20, zmm21, 0xe8\nvpaddd zmm29, zmm29, zmm28\nvpaddd zmm18, zmm18, zmm29\nvprord zmm24, zmm22, 6\nvprord zmm25, zmm22, 11\nvprord zmm26, zmm22, 25\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvmovdqa64 zmm27, zmm22\nvpternlogd zmm27, zmm23, zmm16, 0xca\nvpaddd zmm17, zmm17, zmm31\nvpaddd zmm17, zmm17, zmm27\nvpaddd zmm17, zmm17, zmm26\nvpaddd zmm21, zmm21, zmm17\nvprord zmm24, zmm18, 2\nvprord zmm25, zmm18, 13\nvprord zmm28, zmm18, 22\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvmovdqa64 zmm29, zmm18\nvpternlogd zmm29, zmm19, zmm20, 0xe8\nvpaddd zmm29, zmm29, zmm28\nvpaddd zmm17, zmm17, zmm29\nvprord zmm24, zmm21, 6\nvprord zmm25, zmm21, 11\nvprord zmm26, zmm21, 25\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvmovdqa64 zmm27, zmm21\nvpternlogd zmm27, zmm22, zmm23, 0xca\nvpaddd zmm16, zmm16, zmm31\nvpaddd zmm16, zmm16, zmm27\nvpaddd zmm16, zmm16, zmm26\nvpaddd zmm20, zmm20, zmm16\nvprord zmm24, zmm17, 2\nvprord zmm25, zmm17, 13\nvprord zmm28, zmm17, 22\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvmovdqa64 zmm29, zmm17\nvpternlogd zmm29, zmm18, zmm19, 0xe8\nvpaddd zmm29, zmm29, zmm28\nvpaddd zmm16, zmm16, zmm29"));
        c.report_group("round chain zmm afirst (cyc/round, 8 rounds per rept)", 8, &probe!("vprord zmm24, zmm16, 2\nvprord zmm25, zmm16, 13\nvprord zmm28, zmm16, 22\nvprord zmm29, zmm20, 6\nvprord zmm30, zmm20, 11\nvprord zmm26, zmm20, 25\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvpternlogd zmm26, zmm29, zmm30, 0x96\nvmovdqa64 zmm27, zmm20\nvpternlogd zmm27, zmm21, zmm22, 0xca\nvmovdqa64 zmm29, zmm16\nvpternlogd zmm29, zmm17, zmm18, 0xe8\nvpaddd zmm23, zmm23, zmm31\nvpaddd zmm23, zmm23, zmm27\nvpaddd zmm23, zmm23, zmm26\nvpaddd zmm19, zmm19, zmm23\nvpaddd zmm29, zmm29, zmm28\nvpaddd zmm23, zmm23, zmm29\nvprord zmm24, zmm23, 2\nvprord zmm25, zmm23, 13\nvprord zmm28, zmm23, 22\nvprord zmm29, zmm19, 6\nvprord zmm30, zmm19, 11\nvprord zmm26, zmm19, 25\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvpternlogd zmm26, zmm29, zmm30, 0x96\nvmovdqa64 zmm27, zmm19\nvpternlogd zmm27, zmm20, zmm21, 0xca\nvmovdqa64 zmm29, zmm23\nvpternlogd zmm29, zmm16, zmm17, 0xe8\nvpaddd zmm22, zmm22, zmm31\nvpaddd zmm22, zmm22, zmm27\nvpaddd zmm22, zmm22, zmm26\nvpaddd zmm18, zmm18, zmm22\nvpaddd zmm29, zmm29, zmm28\nvpaddd zmm22, zmm22, zmm29\nvprord zmm24, zmm22, 2\nvprord zmm25, zmm22, 13\nvprord zmm28, zmm22, 22\nvprord zmm29, zmm18, 6\nvprord zmm30, zmm18, 11\nvprord zmm26, zmm18, 25\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvpternlogd zmm26, zmm29, zmm30, 0x96\nvmovdqa64 zmm27, zmm18\nvpternlogd zmm27, zmm19, zmm20, 0xca\nvmovdqa64 zmm29, zmm22\nvpternlogd zmm29, zmm23, zmm16, 0xe8\nvpaddd zmm21, zmm21, zmm31\nvpaddd zmm21, zmm21, zmm27\nvpaddd zmm21, zmm21, zmm26\nvpaddd zmm17, zmm17, zmm21\nvpaddd zmm29, zmm29, zmm28\nvpaddd zmm21, zmm21, zmm29\nvprord zmm24, zmm21, 2\nvprord zmm25, zmm21, 13\nvprord zmm28, zmm21, 22\nvprord zmm29, zmm17, 6\nvprord zmm30, zmm17, 11\nvprord zmm26, zmm17, 25\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvpternlogd zmm26, zmm29, zmm30, 0x96\nvmovdqa64 zmm27, zmm17\nvpternlogd zmm27, zmm18, zmm19, 0xca\nvmovdqa64 zmm29, zmm21\nvpternlogd zmm29, zmm22, zmm23, 0xe8\nvpaddd zmm20, zmm20, zmm31\nvpaddd zmm20, zmm20, zmm27\nvpaddd zmm20, zmm20, zmm26\nvpaddd zmm16, zmm16, zmm20\nvpaddd zmm29, zmm29, zmm28\nvpaddd zmm20, zmm20, zmm29\nvprord zmm24, zmm20, 2\nvprord zmm25, zmm20, 13\nvprord zmm28, zmm20, 22\nvprord zmm29, zmm16, 6\nvprord zmm30, zmm16, 11\nvprord zmm26, zmm16, 25\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvpternlogd zmm26, zmm29, zmm30, 0x96\nvmovdqa64 zmm27, zmm16\nvpternlogd zmm27, zmm17, zmm18, 0xca\nvmovdqa64 zmm29, zmm20\nvpternlogd zmm29, zmm21, zmm22, 0xe8\nvpaddd zmm19, zmm19, zmm31\nvpaddd zmm19, zmm19, zmm27\nvpaddd zmm19, zmm19, zmm26\nvpaddd zmm23, zmm23, zmm19\nvpaddd zmm29, zmm29, zmm28\nvpaddd zmm19, zmm19, zmm29\nvprord zmm24, zmm19, 2\nvprord zmm25, zmm19, 13\nvprord zmm28, zmm19, 22\nvprord zmm29, zmm23, 6\nvprord zmm30, zmm23, 11\nvprord zmm26, zmm23, 25\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvpternlogd zmm26, zmm29, zmm30, 0x96\nvmovdqa64 zmm27, zmm23\nvpternlogd zmm27, zmm16, zmm17, 0xca\nvmovdqa64 zmm29, zmm19\nvpternlogd zmm29, zmm20, zmm21, 0xe8\nvpaddd zmm18, zmm18, zmm31\nvpaddd zmm18, zmm18, zmm27\nvpaddd zmm18, zmm18, zmm26\nvpaddd zmm22, zmm22, zmm18\nvpaddd zmm29, zmm29, zmm28\nvpaddd zmm18, zmm18, zmm29\nvprord zmm24, zmm18, 2\nvprord zmm25, zmm18, 13\nvprord zmm28, zmm18, 22\nvprord zmm29, zmm22, 6\nvprord zmm30, zmm22, 11\nvprord zmm26, zmm22, 25\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvpternlogd zmm26, zmm29, zmm30, 0x96\nvmovdqa64 zmm27, zmm22\nvpternlogd zmm27, zmm23, zmm16, 0xca\nvmovdqa64 zmm29, zmm18\nvpternlogd zmm29, zmm19, zmm20, 0xe8\nvpaddd zmm17, zmm17, zmm31\nvpaddd zmm17, zmm17, zmm27\nvpaddd zmm17, zmm17, zmm26\nvpaddd zmm21, zmm21, zmm17\nvpaddd zmm29, zmm29, zmm28\nvpaddd zmm17, zmm17, zmm29\nvprord zmm24, zmm17, 2\nvprord zmm25, zmm17, 13\nvprord zmm28, zmm17, 22\nvprord zmm29, zmm21, 6\nvprord zmm30, zmm21, 11\nvprord zmm26, zmm21, 25\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvpternlogd zmm26, zmm29, zmm30, 0x96\nvmovdqa64 zmm27, zmm21\nvpternlogd zmm27, zmm22, zmm23, 0xca\nvmovdqa64 zmm29, zmm17\nvpternlogd zmm29, zmm18, zmm19, 0xe8\nvpaddd zmm16, zmm16, zmm31\nvpaddd zmm16, zmm16, zmm27\nvpaddd zmm16, zmm16, zmm26\nvpaddd zmm20, zmm20, zmm16\nvpaddd zmm29, zmm29, zmm28\nvpaddd zmm16, zmm16, zmm29"));
        c.report_group("round chain zmm short (cyc/round, 8 rounds per rept)", 8, &probe!("vprord zmm24, zmm20, 6\nvprord zmm25, zmm20, 11\nvprord zmm26, zmm20, 25\nvmovdqa64 zmm27, zmm20\nvpternlogd zmm27, zmm21, zmm22, 0xca\nvpaddd zmm23, zmm23, zmm31\nvpaddd zmm23, zmm23, zmm27\nvpaddd zmm19, zmm19, zmm23\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvpaddd zmm19, zmm19, zmm26\nvpaddd zmm23, zmm23, zmm26\nvprord zmm24, zmm16, 2\nvprord zmm25, zmm16, 13\nvprord zmm28, zmm16, 22\nvmovdqa64 zmm29, zmm16\nvpternlogd zmm29, zmm17, zmm18, 0xe8\nvpaddd zmm23, zmm23, zmm29\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvpaddd zmm23, zmm23, zmm28\nvprord zmm24, zmm19, 6\nvprord zmm25, zmm19, 11\nvprord zmm26, zmm19, 25\nvmovdqa64 zmm27, zmm19\nvpternlogd zmm27, zmm20, zmm21, 0xca\nvpaddd zmm22, zmm22, zmm31\nvpaddd zmm22, zmm22, zmm27\nvpaddd zmm18, zmm18, zmm22\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvpaddd zmm18, zmm18, zmm26\nvpaddd zmm22, zmm22, zmm26\nvprord zmm24, zmm23, 2\nvprord zmm25, zmm23, 13\nvprord zmm28, zmm23, 22\nvmovdqa64 zmm29, zmm23\nvpternlogd zmm29, zmm16, zmm17, 0xe8\nvpaddd zmm22, zmm22, zmm29\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvpaddd zmm22, zmm22, zmm28\nvprord zmm24, zmm18, 6\nvprord zmm25, zmm18, 11\nvprord zmm26, zmm18, 25\nvmovdqa64 zmm27, zmm18\nvpternlogd zmm27, zmm19, zmm20, 0xca\nvpaddd zmm21, zmm21, zmm31\nvpaddd zmm21, zmm21, zmm27\nvpaddd zmm17, zmm17, zmm21\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvpaddd zmm17, zmm17, zmm26\nvpaddd zmm21, zmm21, zmm26\nvprord zmm24, zmm22, 2\nvprord zmm25, zmm22, 13\nvprord zmm28, zmm22, 22\nvmovdqa64 zmm29, zmm22\nvpternlogd zmm29, zmm23, zmm16, 0xe8\nvpaddd zmm21, zmm21, zmm29\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvpaddd zmm21, zmm21, zmm28\nvprord zmm24, zmm17, 6\nvprord zmm25, zmm17, 11\nvprord zmm26, zmm17, 25\nvmovdqa64 zmm27, zmm17\nvpternlogd zmm27, zmm18, zmm19, 0xca\nvpaddd zmm20, zmm20, zmm31\nvpaddd zmm20, zmm20, zmm27\nvpaddd zmm16, zmm16, zmm20\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvpaddd zmm16, zmm16, zmm26\nvpaddd zmm20, zmm20, zmm26\nvprord zmm24, zmm21, 2\nvprord zmm25, zmm21, 13\nvprord zmm28, zmm21, 22\nvmovdqa64 zmm29, zmm21\nvpternlogd zmm29, zmm22, zmm23, 0xe8\nvpaddd zmm20, zmm20, zmm29\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvpaddd zmm20, zmm20, zmm28\nvprord zmm24, zmm16, 6\nvprord zmm25, zmm16, 11\nvprord zmm26, zmm16, 25\nvmovdqa64 zmm27, zmm16\nvpternlogd zmm27, zmm17, zmm18, 0xca\nvpaddd zmm19, zmm19, zmm31\nvpaddd zmm19, zmm19, zmm27\nvpaddd zmm23, zmm23, zmm19\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvpaddd zmm23, zmm23, zmm26\nvpaddd zmm19, zmm19, zmm26\nvprord zmm24, zmm20, 2\nvprord zmm25, zmm20, 13\nvprord zmm28, zmm20, 22\nvmovdqa64 zmm29, zmm20\nvpternlogd zmm29, zmm21, zmm22, 0xe8\nvpaddd zmm19, zmm19, zmm29\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvpaddd zmm19, zmm19, zmm28\nvprord zmm24, zmm23, 6\nvprord zmm25, zmm23, 11\nvprord zmm26, zmm23, 25\nvmovdqa64 zmm27, zmm23\nvpternlogd zmm27, zmm16, zmm17, 0xca\nvpaddd zmm18, zmm18, zmm31\nvpaddd zmm18, zmm18, zmm27\nvpaddd zmm22, zmm22, zmm18\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvpaddd zmm22, zmm22, zmm26\nvpaddd zmm18, zmm18, zmm26\nvprord zmm24, zmm19, 2\nvprord zmm25, zmm19, 13\nvprord zmm28, zmm19, 22\nvmovdqa64 zmm29, zmm19\nvpternlogd zmm29, zmm20, zmm21, 0xe8\nvpaddd zmm18, zmm18, zmm29\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvpaddd zmm18, zmm18, zmm28\nvprord zmm24, zmm22, 6\nvprord zmm25, zmm22, 11\nvprord zmm26, zmm22, 25\nvmovdqa64 zmm27, zmm22\nvpternlogd zmm27, zmm23, zmm16, 0xca\nvpaddd zmm17, zmm17, zmm31\nvpaddd zmm17, zmm17, zmm27\nvpaddd zmm21, zmm21, zmm17\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvpaddd zmm21, zmm21, zmm26\nvpaddd zmm17, zmm17, zmm26\nvprord zmm24, zmm18, 2\nvprord zmm25, zmm18, 13\nvprord zmm28, zmm18, 22\nvmovdqa64 zmm29, zmm18\nvpternlogd zmm29, zmm19, zmm20, 0xe8\nvpaddd zmm17, zmm17, zmm29\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvpaddd zmm17, zmm17, zmm28\nvprord zmm24, zmm21, 6\nvprord zmm25, zmm21, 11\nvprord zmm26, zmm21, 25\nvmovdqa64 zmm27, zmm21\nvpternlogd zmm27, zmm22, zmm23, 0xca\nvpaddd zmm16, zmm16, zmm31\nvpaddd zmm16, zmm16, zmm27\nvpaddd zmm20, zmm20, zmm16\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvpaddd zmm20, zmm20, zmm26\nvpaddd zmm16, zmm16, zmm26\nvprord zmm24, zmm17, 2\nvprord zmm25, zmm17, 13\nvprord zmm28, zmm17, 22\nvmovdqa64 zmm29, zmm17\nvpternlogd zmm29, zmm18, zmm19, 0xe8\nvpaddd zmm16, zmm16, zmm29\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvpaddd zmm16, zmm16, zmm28"));
        c.report_group("round chain zmm nodep (cyc/round, 8 rounds per rept)", 8, &probe!("vprord zmm24, zmm0, 6\nvprord zmm25, zmm0, 11\nvprord zmm26, zmm0, 25\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvmovdqa64 zmm27, zmm1\nvpternlogd zmm27, zmm2, zmm3, 0xca\nvpaddd zmm4, zmm4, zmm31\nvpaddd zmm5, zmm5, zmm27\nvpaddd zmm6, zmm6, zmm26\nvpaddd zmm7, zmm7, zmm9\nvprord zmm24, zmm1, 2\nvprord zmm25, zmm1, 13\nvprord zmm28, zmm1, 22\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvmovdqa64 zmm29, zmm2\nvpternlogd zmm29, zmm3, zmm8, 0xe8\nvpaddd zmm10, zmm10, zmm28\nvpaddd zmm11, zmm11, zmm29\nvprord zmm24, zmm0, 6\nvprord zmm25, zmm0, 11\nvprord zmm26, zmm0, 25\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvmovdqa64 zmm27, zmm1\nvpternlogd zmm27, zmm2, zmm3, 0xca\nvpaddd zmm4, zmm4, zmm31\nvpaddd zmm5, zmm5, zmm27\nvpaddd zmm6, zmm6, zmm26\nvpaddd zmm7, zmm7, zmm9\nvprord zmm24, zmm1, 2\nvprord zmm25, zmm1, 13\nvprord zmm28, zmm1, 22\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvmovdqa64 zmm29, zmm2\nvpternlogd zmm29, zmm3, zmm8, 0xe8\nvpaddd zmm10, zmm10, zmm28\nvpaddd zmm11, zmm11, zmm29\nvprord zmm24, zmm0, 6\nvprord zmm25, zmm0, 11\nvprord zmm26, zmm0, 25\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvmovdqa64 zmm27, zmm1\nvpternlogd zmm27, zmm2, zmm3, 0xca\nvpaddd zmm4, zmm4, zmm31\nvpaddd zmm5, zmm5, zmm27\nvpaddd zmm6, zmm6, zmm26\nvpaddd zmm7, zmm7, zmm9\nvprord zmm24, zmm1, 2\nvprord zmm25, zmm1, 13\nvprord zmm28, zmm1, 22\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvmovdqa64 zmm29, zmm2\nvpternlogd zmm29, zmm3, zmm8, 0xe8\nvpaddd zmm10, zmm10, zmm28\nvpaddd zmm11, zmm11, zmm29\nvprord zmm24, zmm0, 6\nvprord zmm25, zmm0, 11\nvprord zmm26, zmm0, 25\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvmovdqa64 zmm27, zmm1\nvpternlogd zmm27, zmm2, zmm3, 0xca\nvpaddd zmm4, zmm4, zmm31\nvpaddd zmm5, zmm5, zmm27\nvpaddd zmm6, zmm6, zmm26\nvpaddd zmm7, zmm7, zmm9\nvprord zmm24, zmm1, 2\nvprord zmm25, zmm1, 13\nvprord zmm28, zmm1, 22\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvmovdqa64 zmm29, zmm2\nvpternlogd zmm29, zmm3, zmm8, 0xe8\nvpaddd zmm10, zmm10, zmm28\nvpaddd zmm11, zmm11, zmm29\nvprord zmm24, zmm0, 6\nvprord zmm25, zmm0, 11\nvprord zmm26, zmm0, 25\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvmovdqa64 zmm27, zmm1\nvpternlogd zmm27, zmm2, zmm3, 0xca\nvpaddd zmm4, zmm4, zmm31\nvpaddd zmm5, zmm5, zmm27\nvpaddd zmm6, zmm6, zmm26\nvpaddd zmm7, zmm7, zmm9\nvprord zmm24, zmm1, 2\nvprord zmm25, zmm1, 13\nvprord zmm28, zmm1, 22\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvmovdqa64 zmm29, zmm2\nvpternlogd zmm29, zmm3, zmm8, 0xe8\nvpaddd zmm10, zmm10, zmm28\nvpaddd zmm11, zmm11, zmm29\nvprord zmm24, zmm0, 6\nvprord zmm25, zmm0, 11\nvprord zmm26, zmm0, 25\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvmovdqa64 zmm27, zmm1\nvpternlogd zmm27, zmm2, zmm3, 0xca\nvpaddd zmm4, zmm4, zmm31\nvpaddd zmm5, zmm5, zmm27\nvpaddd zmm6, zmm6, zmm26\nvpaddd zmm7, zmm7, zmm9\nvprord zmm24, zmm1, 2\nvprord zmm25, zmm1, 13\nvprord zmm28, zmm1, 22\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvmovdqa64 zmm29, zmm2\nvpternlogd zmm29, zmm3, zmm8, 0xe8\nvpaddd zmm10, zmm10, zmm28\nvpaddd zmm11, zmm11, zmm29\nvprord zmm24, zmm0, 6\nvprord zmm25, zmm0, 11\nvprord zmm26, zmm0, 25\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvmovdqa64 zmm27, zmm1\nvpternlogd zmm27, zmm2, zmm3, 0xca\nvpaddd zmm4, zmm4, zmm31\nvpaddd zmm5, zmm5, zmm27\nvpaddd zmm6, zmm6, zmm26\nvpaddd zmm7, zmm7, zmm9\nvprord zmm24, zmm1, 2\nvprord zmm25, zmm1, 13\nvprord zmm28, zmm1, 22\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvmovdqa64 zmm29, zmm2\nvpternlogd zmm29, zmm3, zmm8, 0xe8\nvpaddd zmm10, zmm10, zmm28\nvpaddd zmm11, zmm11, zmm29\nvprord zmm24, zmm0, 6\nvprord zmm25, zmm0, 11\nvprord zmm26, zmm0, 25\nvpternlogd zmm26, zmm24, zmm25, 0x96\nvmovdqa64 zmm27, zmm1\nvpternlogd zmm27, zmm2, zmm3, 0xca\nvpaddd zmm4, zmm4, zmm31\nvpaddd zmm5, zmm5, zmm27\nvpaddd zmm6, zmm6, zmm26\nvpaddd zmm7, zmm7, zmm9\nvprord zmm24, zmm1, 2\nvprord zmm25, zmm1, 13\nvprord zmm28, zmm1, 22\nvpternlogd zmm28, zmm24, zmm25, 0x96\nvmovdqa64 zmm29, zmm2\nvpternlogd zmm29, zmm3, zmm8, 0xe8\nvpaddd zmm10, zmm10, zmm28\nvpaddd zmm11, zmm11, zmm29"));
        c.report_group("round chain ymm llvm (cyc/round, 8 rounds per rept)", 8, &probe!("vprord ymm24, ymm20, 6\nvprord ymm25, ymm20, 11\nvprord ymm26, ymm20, 25\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvmovdqa64 ymm27, ymm20\nvpternlogd ymm27, ymm21, ymm22, 0xca\nvpaddd ymm23, ymm23, ymm31\nvpaddd ymm23, ymm23, ymm27\nvpaddd ymm23, ymm23, ymm26\nvpaddd ymm19, ymm19, ymm23\nvprord ymm24, ymm16, 2\nvprord ymm25, ymm16, 13\nvprord ymm28, ymm16, 22\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvmovdqa64 ymm29, ymm16\nvpternlogd ymm29, ymm17, ymm18, 0xe8\nvpaddd ymm29, ymm29, ymm28\nvpaddd ymm23, ymm23, ymm29\nvprord ymm24, ymm19, 6\nvprord ymm25, ymm19, 11\nvprord ymm26, ymm19, 25\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvmovdqa64 ymm27, ymm19\nvpternlogd ymm27, ymm20, ymm21, 0xca\nvpaddd ymm22, ymm22, ymm31\nvpaddd ymm22, ymm22, ymm27\nvpaddd ymm22, ymm22, ymm26\nvpaddd ymm18, ymm18, ymm22\nvprord ymm24, ymm23, 2\nvprord ymm25, ymm23, 13\nvprord ymm28, ymm23, 22\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvmovdqa64 ymm29, ymm23\nvpternlogd ymm29, ymm16, ymm17, 0xe8\nvpaddd ymm29, ymm29, ymm28\nvpaddd ymm22, ymm22, ymm29\nvprord ymm24, ymm18, 6\nvprord ymm25, ymm18, 11\nvprord ymm26, ymm18, 25\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvmovdqa64 ymm27, ymm18\nvpternlogd ymm27, ymm19, ymm20, 0xca\nvpaddd ymm21, ymm21, ymm31\nvpaddd ymm21, ymm21, ymm27\nvpaddd ymm21, ymm21, ymm26\nvpaddd ymm17, ymm17, ymm21\nvprord ymm24, ymm22, 2\nvprord ymm25, ymm22, 13\nvprord ymm28, ymm22, 22\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvmovdqa64 ymm29, ymm22\nvpternlogd ymm29, ymm23, ymm16, 0xe8\nvpaddd ymm29, ymm29, ymm28\nvpaddd ymm21, ymm21, ymm29\nvprord ymm24, ymm17, 6\nvprord ymm25, ymm17, 11\nvprord ymm26, ymm17, 25\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvmovdqa64 ymm27, ymm17\nvpternlogd ymm27, ymm18, ymm19, 0xca\nvpaddd ymm20, ymm20, ymm31\nvpaddd ymm20, ymm20, ymm27\nvpaddd ymm20, ymm20, ymm26\nvpaddd ymm16, ymm16, ymm20\nvprord ymm24, ymm21, 2\nvprord ymm25, ymm21, 13\nvprord ymm28, ymm21, 22\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvmovdqa64 ymm29, ymm21\nvpternlogd ymm29, ymm22, ymm23, 0xe8\nvpaddd ymm29, ymm29, ymm28\nvpaddd ymm20, ymm20, ymm29\nvprord ymm24, ymm16, 6\nvprord ymm25, ymm16, 11\nvprord ymm26, ymm16, 25\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvmovdqa64 ymm27, ymm16\nvpternlogd ymm27, ymm17, ymm18, 0xca\nvpaddd ymm19, ymm19, ymm31\nvpaddd ymm19, ymm19, ymm27\nvpaddd ymm19, ymm19, ymm26\nvpaddd ymm23, ymm23, ymm19\nvprord ymm24, ymm20, 2\nvprord ymm25, ymm20, 13\nvprord ymm28, ymm20, 22\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvmovdqa64 ymm29, ymm20\nvpternlogd ymm29, ymm21, ymm22, 0xe8\nvpaddd ymm29, ymm29, ymm28\nvpaddd ymm19, ymm19, ymm29\nvprord ymm24, ymm23, 6\nvprord ymm25, ymm23, 11\nvprord ymm26, ymm23, 25\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvmovdqa64 ymm27, ymm23\nvpternlogd ymm27, ymm16, ymm17, 0xca\nvpaddd ymm18, ymm18, ymm31\nvpaddd ymm18, ymm18, ymm27\nvpaddd ymm18, ymm18, ymm26\nvpaddd ymm22, ymm22, ymm18\nvprord ymm24, ymm19, 2\nvprord ymm25, ymm19, 13\nvprord ymm28, ymm19, 22\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvmovdqa64 ymm29, ymm19\nvpternlogd ymm29, ymm20, ymm21, 0xe8\nvpaddd ymm29, ymm29, ymm28\nvpaddd ymm18, ymm18, ymm29\nvprord ymm24, ymm22, 6\nvprord ymm25, ymm22, 11\nvprord ymm26, ymm22, 25\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvmovdqa64 ymm27, ymm22\nvpternlogd ymm27, ymm23, ymm16, 0xca\nvpaddd ymm17, ymm17, ymm31\nvpaddd ymm17, ymm17, ymm27\nvpaddd ymm17, ymm17, ymm26\nvpaddd ymm21, ymm21, ymm17\nvprord ymm24, ymm18, 2\nvprord ymm25, ymm18, 13\nvprord ymm28, ymm18, 22\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvmovdqa64 ymm29, ymm18\nvpternlogd ymm29, ymm19, ymm20, 0xe8\nvpaddd ymm29, ymm29, ymm28\nvpaddd ymm17, ymm17, ymm29\nvprord ymm24, ymm21, 6\nvprord ymm25, ymm21, 11\nvprord ymm26, ymm21, 25\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvmovdqa64 ymm27, ymm21\nvpternlogd ymm27, ymm22, ymm23, 0xca\nvpaddd ymm16, ymm16, ymm31\nvpaddd ymm16, ymm16, ymm27\nvpaddd ymm16, ymm16, ymm26\nvpaddd ymm20, ymm20, ymm16\nvprord ymm24, ymm17, 2\nvprord ymm25, ymm17, 13\nvprord ymm28, ymm17, 22\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvmovdqa64 ymm29, ymm17\nvpternlogd ymm29, ymm18, ymm19, 0xe8\nvpaddd ymm29, ymm29, ymm28\nvpaddd ymm16, ymm16, ymm29"));
        c.report_group("round chain ymm afirst (cyc/round, 8 rounds per rept)", 8, &probe!("vprord ymm24, ymm16, 2\nvprord ymm25, ymm16, 13\nvprord ymm28, ymm16, 22\nvprord ymm29, ymm20, 6\nvprord ymm30, ymm20, 11\nvprord ymm26, ymm20, 25\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvpternlogd ymm26, ymm29, ymm30, 0x96\nvmovdqa64 ymm27, ymm20\nvpternlogd ymm27, ymm21, ymm22, 0xca\nvmovdqa64 ymm29, ymm16\nvpternlogd ymm29, ymm17, ymm18, 0xe8\nvpaddd ymm23, ymm23, ymm31\nvpaddd ymm23, ymm23, ymm27\nvpaddd ymm23, ymm23, ymm26\nvpaddd ymm19, ymm19, ymm23\nvpaddd ymm29, ymm29, ymm28\nvpaddd ymm23, ymm23, ymm29\nvprord ymm24, ymm23, 2\nvprord ymm25, ymm23, 13\nvprord ymm28, ymm23, 22\nvprord ymm29, ymm19, 6\nvprord ymm30, ymm19, 11\nvprord ymm26, ymm19, 25\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvpternlogd ymm26, ymm29, ymm30, 0x96\nvmovdqa64 ymm27, ymm19\nvpternlogd ymm27, ymm20, ymm21, 0xca\nvmovdqa64 ymm29, ymm23\nvpternlogd ymm29, ymm16, ymm17, 0xe8\nvpaddd ymm22, ymm22, ymm31\nvpaddd ymm22, ymm22, ymm27\nvpaddd ymm22, ymm22, ymm26\nvpaddd ymm18, ymm18, ymm22\nvpaddd ymm29, ymm29, ymm28\nvpaddd ymm22, ymm22, ymm29\nvprord ymm24, ymm22, 2\nvprord ymm25, ymm22, 13\nvprord ymm28, ymm22, 22\nvprord ymm29, ymm18, 6\nvprord ymm30, ymm18, 11\nvprord ymm26, ymm18, 25\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvpternlogd ymm26, ymm29, ymm30, 0x96\nvmovdqa64 ymm27, ymm18\nvpternlogd ymm27, ymm19, ymm20, 0xca\nvmovdqa64 ymm29, ymm22\nvpternlogd ymm29, ymm23, ymm16, 0xe8\nvpaddd ymm21, ymm21, ymm31\nvpaddd ymm21, ymm21, ymm27\nvpaddd ymm21, ymm21, ymm26\nvpaddd ymm17, ymm17, ymm21\nvpaddd ymm29, ymm29, ymm28\nvpaddd ymm21, ymm21, ymm29\nvprord ymm24, ymm21, 2\nvprord ymm25, ymm21, 13\nvprord ymm28, ymm21, 22\nvprord ymm29, ymm17, 6\nvprord ymm30, ymm17, 11\nvprord ymm26, ymm17, 25\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvpternlogd ymm26, ymm29, ymm30, 0x96\nvmovdqa64 ymm27, ymm17\nvpternlogd ymm27, ymm18, ymm19, 0xca\nvmovdqa64 ymm29, ymm21\nvpternlogd ymm29, ymm22, ymm23, 0xe8\nvpaddd ymm20, ymm20, ymm31\nvpaddd ymm20, ymm20, ymm27\nvpaddd ymm20, ymm20, ymm26\nvpaddd ymm16, ymm16, ymm20\nvpaddd ymm29, ymm29, ymm28\nvpaddd ymm20, ymm20, ymm29\nvprord ymm24, ymm20, 2\nvprord ymm25, ymm20, 13\nvprord ymm28, ymm20, 22\nvprord ymm29, ymm16, 6\nvprord ymm30, ymm16, 11\nvprord ymm26, ymm16, 25\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvpternlogd ymm26, ymm29, ymm30, 0x96\nvmovdqa64 ymm27, ymm16\nvpternlogd ymm27, ymm17, ymm18, 0xca\nvmovdqa64 ymm29, ymm20\nvpternlogd ymm29, ymm21, ymm22, 0xe8\nvpaddd ymm19, ymm19, ymm31\nvpaddd ymm19, ymm19, ymm27\nvpaddd ymm19, ymm19, ymm26\nvpaddd ymm23, ymm23, ymm19\nvpaddd ymm29, ymm29, ymm28\nvpaddd ymm19, ymm19, ymm29\nvprord ymm24, ymm19, 2\nvprord ymm25, ymm19, 13\nvprord ymm28, ymm19, 22\nvprord ymm29, ymm23, 6\nvprord ymm30, ymm23, 11\nvprord ymm26, ymm23, 25\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvpternlogd ymm26, ymm29, ymm30, 0x96\nvmovdqa64 ymm27, ymm23\nvpternlogd ymm27, ymm16, ymm17, 0xca\nvmovdqa64 ymm29, ymm19\nvpternlogd ymm29, ymm20, ymm21, 0xe8\nvpaddd ymm18, ymm18, ymm31\nvpaddd ymm18, ymm18, ymm27\nvpaddd ymm18, ymm18, ymm26\nvpaddd ymm22, ymm22, ymm18\nvpaddd ymm29, ymm29, ymm28\nvpaddd ymm18, ymm18, ymm29\nvprord ymm24, ymm18, 2\nvprord ymm25, ymm18, 13\nvprord ymm28, ymm18, 22\nvprord ymm29, ymm22, 6\nvprord ymm30, ymm22, 11\nvprord ymm26, ymm22, 25\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvpternlogd ymm26, ymm29, ymm30, 0x96\nvmovdqa64 ymm27, ymm22\nvpternlogd ymm27, ymm23, ymm16, 0xca\nvmovdqa64 ymm29, ymm18\nvpternlogd ymm29, ymm19, ymm20, 0xe8\nvpaddd ymm17, ymm17, ymm31\nvpaddd ymm17, ymm17, ymm27\nvpaddd ymm17, ymm17, ymm26\nvpaddd ymm21, ymm21, ymm17\nvpaddd ymm29, ymm29, ymm28\nvpaddd ymm17, ymm17, ymm29\nvprord ymm24, ymm17, 2\nvprord ymm25, ymm17, 13\nvprord ymm28, ymm17, 22\nvprord ymm29, ymm21, 6\nvprord ymm30, ymm21, 11\nvprord ymm26, ymm21, 25\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvpternlogd ymm26, ymm29, ymm30, 0x96\nvmovdqa64 ymm27, ymm21\nvpternlogd ymm27, ymm22, ymm23, 0xca\nvmovdqa64 ymm29, ymm17\nvpternlogd ymm29, ymm18, ymm19, 0xe8\nvpaddd ymm16, ymm16, ymm31\nvpaddd ymm16, ymm16, ymm27\nvpaddd ymm16, ymm16, ymm26\nvpaddd ymm20, ymm20, ymm16\nvpaddd ymm29, ymm29, ymm28\nvpaddd ymm16, ymm16, ymm29"));
        c.report_group("round chain ymm short (cyc/round, 8 rounds per rept)", 8, &probe!("vprord ymm24, ymm20, 6\nvprord ymm25, ymm20, 11\nvprord ymm26, ymm20, 25\nvmovdqa64 ymm27, ymm20\nvpternlogd ymm27, ymm21, ymm22, 0xca\nvpaddd ymm23, ymm23, ymm31\nvpaddd ymm23, ymm23, ymm27\nvpaddd ymm19, ymm19, ymm23\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvpaddd ymm19, ymm19, ymm26\nvpaddd ymm23, ymm23, ymm26\nvprord ymm24, ymm16, 2\nvprord ymm25, ymm16, 13\nvprord ymm28, ymm16, 22\nvmovdqa64 ymm29, ymm16\nvpternlogd ymm29, ymm17, ymm18, 0xe8\nvpaddd ymm23, ymm23, ymm29\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvpaddd ymm23, ymm23, ymm28\nvprord ymm24, ymm19, 6\nvprord ymm25, ymm19, 11\nvprord ymm26, ymm19, 25\nvmovdqa64 ymm27, ymm19\nvpternlogd ymm27, ymm20, ymm21, 0xca\nvpaddd ymm22, ymm22, ymm31\nvpaddd ymm22, ymm22, ymm27\nvpaddd ymm18, ymm18, ymm22\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvpaddd ymm18, ymm18, ymm26\nvpaddd ymm22, ymm22, ymm26\nvprord ymm24, ymm23, 2\nvprord ymm25, ymm23, 13\nvprord ymm28, ymm23, 22\nvmovdqa64 ymm29, ymm23\nvpternlogd ymm29, ymm16, ymm17, 0xe8\nvpaddd ymm22, ymm22, ymm29\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvpaddd ymm22, ymm22, ymm28\nvprord ymm24, ymm18, 6\nvprord ymm25, ymm18, 11\nvprord ymm26, ymm18, 25\nvmovdqa64 ymm27, ymm18\nvpternlogd ymm27, ymm19, ymm20, 0xca\nvpaddd ymm21, ymm21, ymm31\nvpaddd ymm21, ymm21, ymm27\nvpaddd ymm17, ymm17, ymm21\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvpaddd ymm17, ymm17, ymm26\nvpaddd ymm21, ymm21, ymm26\nvprord ymm24, ymm22, 2\nvprord ymm25, ymm22, 13\nvprord ymm28, ymm22, 22\nvmovdqa64 ymm29, ymm22\nvpternlogd ymm29, ymm23, ymm16, 0xe8\nvpaddd ymm21, ymm21, ymm29\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvpaddd ymm21, ymm21, ymm28\nvprord ymm24, ymm17, 6\nvprord ymm25, ymm17, 11\nvprord ymm26, ymm17, 25\nvmovdqa64 ymm27, ymm17\nvpternlogd ymm27, ymm18, ymm19, 0xca\nvpaddd ymm20, ymm20, ymm31\nvpaddd ymm20, ymm20, ymm27\nvpaddd ymm16, ymm16, ymm20\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvpaddd ymm16, ymm16, ymm26\nvpaddd ymm20, ymm20, ymm26\nvprord ymm24, ymm21, 2\nvprord ymm25, ymm21, 13\nvprord ymm28, ymm21, 22\nvmovdqa64 ymm29, ymm21\nvpternlogd ymm29, ymm22, ymm23, 0xe8\nvpaddd ymm20, ymm20, ymm29\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvpaddd ymm20, ymm20, ymm28\nvprord ymm24, ymm16, 6\nvprord ymm25, ymm16, 11\nvprord ymm26, ymm16, 25\nvmovdqa64 ymm27, ymm16\nvpternlogd ymm27, ymm17, ymm18, 0xca\nvpaddd ymm19, ymm19, ymm31\nvpaddd ymm19, ymm19, ymm27\nvpaddd ymm23, ymm23, ymm19\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvpaddd ymm23, ymm23, ymm26\nvpaddd ymm19, ymm19, ymm26\nvprord ymm24, ymm20, 2\nvprord ymm25, ymm20, 13\nvprord ymm28, ymm20, 22\nvmovdqa64 ymm29, ymm20\nvpternlogd ymm29, ymm21, ymm22, 0xe8\nvpaddd ymm19, ymm19, ymm29\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvpaddd ymm19, ymm19, ymm28\nvprord ymm24, ymm23, 6\nvprord ymm25, ymm23, 11\nvprord ymm26, ymm23, 25\nvmovdqa64 ymm27, ymm23\nvpternlogd ymm27, ymm16, ymm17, 0xca\nvpaddd ymm18, ymm18, ymm31\nvpaddd ymm18, ymm18, ymm27\nvpaddd ymm22, ymm22, ymm18\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvpaddd ymm22, ymm22, ymm26\nvpaddd ymm18, ymm18, ymm26\nvprord ymm24, ymm19, 2\nvprord ymm25, ymm19, 13\nvprord ymm28, ymm19, 22\nvmovdqa64 ymm29, ymm19\nvpternlogd ymm29, ymm20, ymm21, 0xe8\nvpaddd ymm18, ymm18, ymm29\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvpaddd ymm18, ymm18, ymm28\nvprord ymm24, ymm22, 6\nvprord ymm25, ymm22, 11\nvprord ymm26, ymm22, 25\nvmovdqa64 ymm27, ymm22\nvpternlogd ymm27, ymm23, ymm16, 0xca\nvpaddd ymm17, ymm17, ymm31\nvpaddd ymm17, ymm17, ymm27\nvpaddd ymm21, ymm21, ymm17\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvpaddd ymm21, ymm21, ymm26\nvpaddd ymm17, ymm17, ymm26\nvprord ymm24, ymm18, 2\nvprord ymm25, ymm18, 13\nvprord ymm28, ymm18, 22\nvmovdqa64 ymm29, ymm18\nvpternlogd ymm29, ymm19, ymm20, 0xe8\nvpaddd ymm17, ymm17, ymm29\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvpaddd ymm17, ymm17, ymm28\nvprord ymm24, ymm21, 6\nvprord ymm25, ymm21, 11\nvprord ymm26, ymm21, 25\nvmovdqa64 ymm27, ymm21\nvpternlogd ymm27, ymm22, ymm23, 0xca\nvpaddd ymm16, ymm16, ymm31\nvpaddd ymm16, ymm16, ymm27\nvpaddd ymm20, ymm20, ymm16\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvpaddd ymm20, ymm20, ymm26\nvpaddd ymm16, ymm16, ymm26\nvprord ymm24, ymm17, 2\nvprord ymm25, ymm17, 13\nvprord ymm28, ymm17, 22\nvmovdqa64 ymm29, ymm17\nvpternlogd ymm29, ymm18, ymm19, 0xe8\nvpaddd ymm16, ymm16, ymm29\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvpaddd ymm16, ymm16, ymm28"));
        c.report_group("round chain ymm nodep (cyc/round, 8 rounds per rept)", 8, &probe!("vprord ymm24, ymm0, 6\nvprord ymm25, ymm0, 11\nvprord ymm26, ymm0, 25\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvmovdqa64 ymm27, ymm1\nvpternlogd ymm27, ymm2, ymm3, 0xca\nvpaddd ymm4, ymm4, ymm31\nvpaddd ymm5, ymm5, ymm27\nvpaddd ymm6, ymm6, ymm26\nvpaddd ymm7, ymm7, ymm9\nvprord ymm24, ymm1, 2\nvprord ymm25, ymm1, 13\nvprord ymm28, ymm1, 22\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvmovdqa64 ymm29, ymm2\nvpternlogd ymm29, ymm3, ymm8, 0xe8\nvpaddd ymm10, ymm10, ymm28\nvpaddd ymm11, ymm11, ymm29\nvprord ymm24, ymm0, 6\nvprord ymm25, ymm0, 11\nvprord ymm26, ymm0, 25\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvmovdqa64 ymm27, ymm1\nvpternlogd ymm27, ymm2, ymm3, 0xca\nvpaddd ymm4, ymm4, ymm31\nvpaddd ymm5, ymm5, ymm27\nvpaddd ymm6, ymm6, ymm26\nvpaddd ymm7, ymm7, ymm9\nvprord ymm24, ymm1, 2\nvprord ymm25, ymm1, 13\nvprord ymm28, ymm1, 22\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvmovdqa64 ymm29, ymm2\nvpternlogd ymm29, ymm3, ymm8, 0xe8\nvpaddd ymm10, ymm10, ymm28\nvpaddd ymm11, ymm11, ymm29\nvprord ymm24, ymm0, 6\nvprord ymm25, ymm0, 11\nvprord ymm26, ymm0, 25\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvmovdqa64 ymm27, ymm1\nvpternlogd ymm27, ymm2, ymm3, 0xca\nvpaddd ymm4, ymm4, ymm31\nvpaddd ymm5, ymm5, ymm27\nvpaddd ymm6, ymm6, ymm26\nvpaddd ymm7, ymm7, ymm9\nvprord ymm24, ymm1, 2\nvprord ymm25, ymm1, 13\nvprord ymm28, ymm1, 22\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvmovdqa64 ymm29, ymm2\nvpternlogd ymm29, ymm3, ymm8, 0xe8\nvpaddd ymm10, ymm10, ymm28\nvpaddd ymm11, ymm11, ymm29\nvprord ymm24, ymm0, 6\nvprord ymm25, ymm0, 11\nvprord ymm26, ymm0, 25\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvmovdqa64 ymm27, ymm1\nvpternlogd ymm27, ymm2, ymm3, 0xca\nvpaddd ymm4, ymm4, ymm31\nvpaddd ymm5, ymm5, ymm27\nvpaddd ymm6, ymm6, ymm26\nvpaddd ymm7, ymm7, ymm9\nvprord ymm24, ymm1, 2\nvprord ymm25, ymm1, 13\nvprord ymm28, ymm1, 22\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvmovdqa64 ymm29, ymm2\nvpternlogd ymm29, ymm3, ymm8, 0xe8\nvpaddd ymm10, ymm10, ymm28\nvpaddd ymm11, ymm11, ymm29\nvprord ymm24, ymm0, 6\nvprord ymm25, ymm0, 11\nvprord ymm26, ymm0, 25\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvmovdqa64 ymm27, ymm1\nvpternlogd ymm27, ymm2, ymm3, 0xca\nvpaddd ymm4, ymm4, ymm31\nvpaddd ymm5, ymm5, ymm27\nvpaddd ymm6, ymm6, ymm26\nvpaddd ymm7, ymm7, ymm9\nvprord ymm24, ymm1, 2\nvprord ymm25, ymm1, 13\nvprord ymm28, ymm1, 22\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvmovdqa64 ymm29, ymm2\nvpternlogd ymm29, ymm3, ymm8, 0xe8\nvpaddd ymm10, ymm10, ymm28\nvpaddd ymm11, ymm11, ymm29\nvprord ymm24, ymm0, 6\nvprord ymm25, ymm0, 11\nvprord ymm26, ymm0, 25\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvmovdqa64 ymm27, ymm1\nvpternlogd ymm27, ymm2, ymm3, 0xca\nvpaddd ymm4, ymm4, ymm31\nvpaddd ymm5, ymm5, ymm27\nvpaddd ymm6, ymm6, ymm26\nvpaddd ymm7, ymm7, ymm9\nvprord ymm24, ymm1, 2\nvprord ymm25, ymm1, 13\nvprord ymm28, ymm1, 22\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvmovdqa64 ymm29, ymm2\nvpternlogd ymm29, ymm3, ymm8, 0xe8\nvpaddd ymm10, ymm10, ymm28\nvpaddd ymm11, ymm11, ymm29\nvprord ymm24, ymm0, 6\nvprord ymm25, ymm0, 11\nvprord ymm26, ymm0, 25\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvmovdqa64 ymm27, ymm1\nvpternlogd ymm27, ymm2, ymm3, 0xca\nvpaddd ymm4, ymm4, ymm31\nvpaddd ymm5, ymm5, ymm27\nvpaddd ymm6, ymm6, ymm26\nvpaddd ymm7, ymm7, ymm9\nvprord ymm24, ymm1, 2\nvprord ymm25, ymm1, 13\nvprord ymm28, ymm1, 22\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvmovdqa64 ymm29, ymm2\nvpternlogd ymm29, ymm3, ymm8, 0xe8\nvpaddd ymm10, ymm10, ymm28\nvpaddd ymm11, ymm11, ymm29\nvprord ymm24, ymm0, 6\nvprord ymm25, ymm0, 11\nvprord ymm26, ymm0, 25\nvpternlogd ymm26, ymm24, ymm25, 0x96\nvmovdqa64 ymm27, ymm1\nvpternlogd ymm27, ymm2, ymm3, 0xca\nvpaddd ymm4, ymm4, ymm31\nvpaddd ymm5, ymm5, ymm27\nvpaddd ymm6, ymm6, ymm26\nvpaddd ymm7, ymm7, ymm9\nvprord ymm24, ymm1, 2\nvprord ymm25, ymm1, 13\nvprord ymm28, ymm1, 22\nvpternlogd ymm28, ymm24, ymm25, 0x96\nvmovdqa64 ymm29, ymm2\nvpternlogd ymm29, ymm3, ymm8, 0xe8\nvpaddd ymm10, ymm10, ymm28\nvpaddd ymm11, ymm11, ymm29"));
    }
}

fn main() {
    #[cfg(target_arch = "x86_64")]
    {
        if !(std::is_x86_feature_detected!("avx512f")
            && std::is_x86_feature_detected!("avx512vl")
            && std::is_x86_feature_detected!("sha"))
        {
            eprintln!("needs avx512f+avx512vl+sha");
            return;
        }
        // SAFETY: features checked above.
        unsafe { probes::run() }
    }
}
