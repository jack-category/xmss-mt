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

//! Parameter sets (RFC 8391 / NIST SP 800-208), SHA-256 with n = 32, w = 16.

use crate::Error;

/// Hash output size in bytes (n).
pub const N: usize = 32;
/// Winternitz parameter.
pub const W: u32 = 16;
/// Message digits per WOTS+ signature: 8n / lg(w).
pub const WOTS_LEN1: usize = 64;
/// Checksum digits per WOTS+ signature.
pub const WOTS_LEN2: usize = 3;
/// Chains per WOTS+ key.
pub const WOTS_LEN: usize = WOTS_LEN1 + WOTS_LEN2;
/// Bytes of a WOTS+ signature (or public key).
pub const WOTS_SIG_BYTES: usize = WOTS_LEN * N;
/// Bytes of an encoded public key: `OID || root || PUB_SEED`.
pub const PK_BYTES: usize = 4 + 2 * N;

/// The two OID registries of RFC 8391. They overlap numerically, so an OID
/// only identifies a parameter set together with its family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    /// Single-tree XMSS (4-byte index field).
    Xmss,
    /// Multi-tree XMSS^MT (ceil(h/8)-byte index field).
    XmssMt,
}

/// An XMSS or XMSS^MT parameter set. All supported sets use SHA-256,
/// n = 32 and w = 16; they differ in total height `h` and layer count `d`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Params {
    pub name: &'static str,
    pub family: Family,
    /// OID within the family's registry (0 for custom test parameters).
    pub oid: u32,
    /// Total tree height (signatures per key: 2^h).
    pub h: u32,
    /// Number of layers.
    pub d: u32,
}

macro_rules! sets {
    ($($ident:ident = ($name:literal, $fam:ident, $oid:literal, $h:literal, $d:literal);)*) => {
        impl Params {
            $(pub const $ident: Params = Params { name: $name, family: Family::$fam, oid: $oid, h: $h, d: $d };)*
            /// Every standard parameter set this crate implements.
            pub const ALL: &'static [Params] = &[$(Params::$ident),*];
        }
    };
}

sets! {
    XMSS_SHA2_10_256 = ("XMSS-SHA2_10_256", Xmss, 0x01, 10, 1);
    XMSS_SHA2_16_256 = ("XMSS-SHA2_16_256", Xmss, 0x02, 16, 1);
    XMSS_SHA2_20_256 = ("XMSS-SHA2_20_256", Xmss, 0x03, 20, 1);
    XMSSMT_SHA2_20_2_256 = ("XMSSMT-SHA2_20/2_256", XmssMt, 0x01, 20, 2);
    XMSSMT_SHA2_20_4_256 = ("XMSSMT-SHA2_20/4_256", XmssMt, 0x02, 20, 4);
    XMSSMT_SHA2_40_2_256 = ("XMSSMT-SHA2_40/2_256", XmssMt, 0x03, 40, 2);
    XMSSMT_SHA2_40_4_256 = ("XMSSMT-SHA2_40/4_256", XmssMt, 0x04, 40, 4);
    XMSSMT_SHA2_40_8_256 = ("XMSSMT-SHA2_40/8_256", XmssMt, 0x05, 40, 8);
    XMSSMT_SHA2_60_3_256 = ("XMSSMT-SHA2_60/3_256", XmssMt, 0x06, 60, 3);
    XMSSMT_SHA2_60_6_256 = ("XMSSMT-SHA2_60/6_256", XmssMt, 0x07, 60, 6);
    XMSSMT_SHA2_60_12_256 = ("XMSSMT-SHA2_60/12_256", XmssMt, 0x08, 60, 12);
}

impl Params {
    /// Looks up a standard set by family and OID.
    pub fn from_oid(family: Family, oid: u32) -> Result<Params, Error> {
        Params::ALL
            .iter()
            .find(|p| p.family == family && p.oid == oid)
            .copied()
            .ok_or(Error::UnknownOid(oid))
    }

    /// Looks up a standard set by its RFC name, e.g. `"XMSSMT-SHA2_60/6_256"`.
    pub fn from_name(name: &str) -> Option<Params> {
        Params::ALL.iter().find(|p| p.name == name).copied()
    }

    /// Non-standard XMSS^MT parameters (OID 0), e.g. tiny trees for tests.
    /// Requires `d >= 1`, `d | h`, `h <= 60` and `h / d <= 20`.
    pub fn custom(h: u32, d: u32) -> Result<Params, Error> {
        if d == 0 || h == 0 || !h.is_multiple_of(d) || h > 60 || h / d > 20 {
            return Err(Error::InvalidParams);
        }
        Ok(Params {
            name: "custom",
            family: Family::XmssMt,
            oid: 0,
            h,
            d,
        })
    }

    /// Height of each subtree (h / d).
    #[inline]
    pub const fn tree_height(&self) -> u32 {
        self.h / self.d
    }

    /// Leaves per subtree.
    #[inline]
    pub const fn leaves_per_tree(&self) -> u32 {
        1 << self.tree_height()
    }

    /// Number of signatures a key can make (2^h).
    #[inline]
    pub const fn max_signatures(&self) -> u64 {
        1u64 << self.h
    }

    /// Bytes of the signature's index field.
    #[inline]
    pub const fn index_bytes(&self) -> usize {
        match self.family {
            Family::Xmss => 4,
            Family::XmssMt => self.h.div_ceil(8) as usize,
        }
    }

    /// Bytes of one layer of a signature: WOTS+ signature plus auth path.
    #[inline]
    pub const fn layer_bytes(&self) -> usize {
        (WOTS_LEN + self.tree_height() as usize) * N
    }

    /// Bytes of an encoded signature.
    #[inline]
    pub const fn sig_bytes(&self) -> usize {
        self.index_bytes() + N + self.d as usize * self.layer_bytes()
    }

    /// Number of subtrees at `layer`.
    #[inline]
    pub const fn trees_at_layer(&self, layer: u32) -> u64 {
        1u64 << (self.h - self.tree_height() * (layer + 1))
    }

    /// The subtree at `layer` that index `idx` passes through.
    #[inline]
    pub const fn tree_index(&self, idx: u64, layer: u32) -> u64 {
        let shift = self.tree_height() * (layer + 1);
        if shift >= 64 { 0 } else { idx >> shift }
    }

    /// The leaf within that subtree.
    #[inline]
    pub const fn leaf_index(&self, idx: u64, layer: u32) -> u32 {
        ((idx >> (self.tree_height() * layer)) & (self.leaves_per_tree() as u64 - 1)) as u32
    }
}

impl std::fmt::Display for Params {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.oid == 0 {
            write!(f, "custom h={} d={}", self.h, self.d)
        } else {
            f.write_str(self.name)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_rfc() {
        let want = [
            (Params::XMSS_SHA2_10_256, 2500),
            (Params::XMSSMT_SHA2_20_2_256, 4963),
            (Params::XMSSMT_SHA2_20_4_256, 9251),
            (Params::XMSSMT_SHA2_40_2_256, 5605),
            (Params::XMSSMT_SHA2_40_4_256, 9893),
            (Params::XMSSMT_SHA2_40_8_256, 18469),
            (Params::XMSSMT_SHA2_60_3_256, 8392),
            (Params::XMSSMT_SHA2_60_6_256, 14824),
            (Params::XMSSMT_SHA2_60_12_256, 27688),
        ];
        for (p, n) in want {
            assert_eq!(p.sig_bytes(), n, "{p}");
        }
    }

    #[test]
    fn index_split() {
        let p = Params::XMSSMT_SHA2_60_6_256;
        let idx = (5u64 << 50) | (7 << 10) | 3;
        assert_eq!(p.leaf_index(idx, 0), 3);
        assert_eq!(p.tree_index(idx, 0), (5 << 40) | 7);
        assert_eq!(p.leaf_index(idx, 1), 7);
        assert_eq!(p.leaf_index(idx, 5), 5);
        assert_eq!(p.tree_index(idx, 5), 0);
    }
}
