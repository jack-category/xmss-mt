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
