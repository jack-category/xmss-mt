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

//! Error type.

use crate::index_log::LogError;

#[derive(Debug)]
pub enum Error {
    /// Malformed encoding (wrong length or magic).
    InvalidLength,
    /// Unsupported or inconsistent parameters.
    InvalidParams,
    /// OID not in the registry, or not matching the expected parameters.
    UnknownOid(u32),
    /// Signature verification failed.
    InvalidSignature,
    /// The OS random number generator failed.
    Rng,
    /// Every index of the key has been used (or reserved and lost).
    Exhausted,
    /// The durable reservation is used up and could not be extended without
    /// blocking (`try_sign`), or the log failed while extending it.
    ReservationUnavailable,
    /// The index log reported a conflicting writer or another fatal
    /// condition; the signer refuses to sign from now on.
    Poisoned,
    /// An internal consistency check failed (a bug in this crate): the
    /// caches picked up for an index did not belong to that index's subtree
    /// or OTS key. Nothing was released for the index, and the signer
    /// refuses to sign from now on (later calls return `Poisoned`).
    Internal(&'static str),
    /// The index log has no record for an existing key.
    UnknownKeyState,
    /// The secret key's seeds do not generate its stored root (a damaged or
    /// mismatched SK_SEED): it would only produce invalid signatures.
    KeyMismatch,
    /// An error from the index log.
    Log(LogError),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::InvalidLength => f.write_str("invalid encoding length"),
            Error::InvalidParams => f.write_str("invalid parameters"),
            Error::UnknownOid(o) => write!(f, "unknown or mismatched OID {o:#x}"),
            Error::InvalidSignature => f.write_str("invalid signature"),
            Error::Rng => f.write_str("random number generator failure"),
            Error::Exhausted => f.write_str("key exhausted"),
            Error::ReservationUnavailable => f.write_str("no durably reserved index available"),
            Error::Poisoned => f.write_str("signer poisoned by an earlier fatal error"),
            Error::Internal(m) => write!(f, "internal consistency check failed: {m}"),
            Error::UnknownKeyState => f.write_str("index log has no record for this key"),
            Error::KeyMismatch => f.write_str("secret key does not match its public key"),
            Error::Log(e) => write!(f, "index log: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<LogError> for Error {
    fn from(e: LogError) -> Self {
        Error::Log(e)
    }
}
