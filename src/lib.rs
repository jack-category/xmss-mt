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

//! XMSS^MT (RFC 8391) with SHA-256, n = 32, w = 16, tuned for AMD Zen4/Zen5.
//!
//! * [`SecretKey`] / [`PublicKey`]: keys and key generation
//!   (SP 800-208 WOTS+ secret-key derivation).
//! * [`verify`]: signature verification.
//! * [`Signer`]: stateful signing with cached subtrees, a cache of
//!   bottom-layer WOTS+ chain values, background maintenance and an
//!   [`IndexLog`] that durably reserves indices before any signature is
//!   released.
//! * [`sha256`]: the batch SHA-256 compression layer everything runs on.
#![deny(unsafe_op_in_unsafe_fn)]
// The batch functions take (context, address parts, ranges, scratch) by design.
#![allow(clippy::too_many_arguments)]

pub mod batch_verify;
pub mod error;
pub mod hash;
pub mod index_log;
pub mod keys;
pub mod params;
pub mod sha256;
pub mod signer;
pub mod tree;
pub mod wots;

pub use batch_verify::verify_batch;
pub use error::Error;
pub use index_log::{FileIndexLog, FnIndexLog, IndexLog, LogError, MemoryIndexLog};
pub use keys::{KeyId, PublicKey, SecretKey, Verifier, signature_index, verify};
pub use params::{Family, Params};
pub use signer::{MaintenanceHandle, Signer, SignerConfig};
