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

//! Runtime CPU feature detection, done once and cached.

use std::sync::OnceLock;

/// Micro-architecture family, used to pick built-in cost-model defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpuKind {
    /// AMD family 19h with AVX-512 (Zen4: 256-bit datapaths, zmm
    /// double-pumped).
    Zen4,
    /// AMD family 1Ah (Zen5: 512-bit datapaths on desktop/server parts).
    Zen5,
    Other,
}

/// CPU capabilities relevant to the SHA-256 kernels.
#[derive(Clone, Copy, Debug)]
pub struct CpuFeatures {
    pub sha: bool,
    pub avx512f: bool,
    pub avx512vl: bool,
    pub kind: CpuKind,
}

/// Detected features of the running CPU (cached after the first call).
pub fn cpu_features() -> &'static CpuFeatures {
    static FEATURES: OnceLock<CpuFeatures> = OnceLock::new();
    FEATURES.get_or_init(detect)
}

#[cfg(target_arch = "x86_64")]
fn detect() -> CpuFeatures {
    use core::arch::x86_64::__cpuid;
    let sha = std::is_x86_feature_detected!("sha")
        && std::is_x86_feature_detected!("sse4.1")
        && std::is_x86_feature_detected!("ssse3");
    let avx512f = std::is_x86_feature_detected!("avx512f");
    let avx512vl = std::is_x86_feature_detected!("avx512vl");
    // `__cpuid` is unsafe on older compilers (including 1.91) and safe on
    // newer ones; the block keeps the declared MSRV (1.89) building.
    // SAFETY: CPUID leaves 0 and 1 exist on every x86-64 CPU.
    #[allow(unused_unsafe)]
    let (leaf0, leaf1) = unsafe { (__cpuid(0), __cpuid(1)) };
    let amd = leaf0.ebx == u32::from_le_bytes(*b"Auth")
        && leaf0.edx == u32::from_le_bytes(*b"enti")
        && leaf0.ecx == u32::from_le_bytes(*b"cAMD");
    let eax = leaf1.eax;
    let base_family = (eax >> 8) & 0xf;
    let family = if base_family == 0xf {
        base_family + ((eax >> 20) & 0xff)
    } else {
        base_family
    };
    let kind = match (amd, family) {
        (true, 0x19) if avx512f => CpuKind::Zen4,
        (true, 0x1a) => CpuKind::Zen5,
        _ => CpuKind::Other,
    };
    CpuFeatures {
        sha,
        avx512f,
        avx512vl,
        kind,
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn detect() -> CpuFeatures {
    CpuFeatures {
        sha: false,
        avx512f: false,
        avx512vl: false,
        kind: CpuKind::Other,
    }
}
