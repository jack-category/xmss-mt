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

//! Durable signature-index reservation (the "WAL hook").
//!
//! A stateful signature scheme must never use an index twice. The
//! [`crate::Signer`] therefore only releases a signature for index `i` after
//! an [`IndexLog`] has durably recorded a high-water mark `> i`. It reserves
//! indices in chunks (one durable write per chunk) and extends the
//! reservation from a background thread before it runs out, so signing
//! normally never waits for storage. A crash loses the unused rest of the
//! reservation; those indices are never reissued.
//!
//! Only the high-water mark needs persisting: every cache the signer keeps
//! is a deterministic function of the secret key and the index and is
//! rebuilt at startup.

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::keys::KeyId;
use crate::sha256;

#[derive(Debug)]
pub enum LogError {
    /// The stored value is not the `prev` the caller expected: another
    /// writer exists (or the log was rolled back). Fatal for the signer.
    Conflict {
        current: Option<u64>,
    },
    /// The log belongs to a different key.
    WrongKey,
    /// The log is unreadable.
    Corrupt(&'static str),
    /// The log is locked by another process or handle.
    Locked,
    /// The log file was replaced, renamed or unlinked while open (another
    /// writer may exist). Fatal for the signer.
    Replaced,
    Io(std::io::Error),
    Other(Box<dyn std::error::Error + Send + Sync>),
}

impl std::fmt::Display for LogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LogError::Conflict { current } => {
                write!(f, "conflicting high-water mark (stored {current:?})")
            }
            LogError::WrongKey => f.write_str("log belongs to a different key"),
            LogError::Corrupt(m) => write!(f, "corrupt log: {m}"),
            LogError::Locked => f.write_str("log is locked by another user"),
            LogError::Replaced => f.write_str("log file was replaced while open"),
            LogError::Io(e) => write!(f, "{e}"),
            LogError::Other(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for LogError {}

impl From<std::io::Error> for LogError {
    fn from(e: std::io::Error) -> Self {
        LogError::Io(e)
    }
}

/// Durable storage for a key's index high-water mark.
///
/// Implementations must make `advance` durable (fsync / replicated commit)
/// before returning `Ok`, must reject an `advance` whose `prev` does not
/// match the stored value with [`LogError::Conflict`], and must never go
/// backwards. A signer calls `advance` from one thread at a time.
///
/// The signer treats [`LogError::Conflict`], [`LogError::WrongKey`] and
/// [`LogError::Replaced`] as fatal (it stops signing); other errors from a
/// background extension are retried with backoff.
pub trait IndexLog: Send + Sync {
    /// The durable high-water mark for `key` (every index below it may have
    /// been used), or `None` if the log has no record for `key`.
    fn load(&self, key: &KeyId) -> Result<Option<u64>, LogError>;

    /// Durably replaces the high-water mark `prev` (`None`: create the
    /// record) with `new > prev`.
    fn advance(&self, key: &KeyId, prev: Option<u64>, new: u64) -> Result<(), LogError>;
}

impl<T: IndexLog + ?Sized> IndexLog for std::sync::Arc<T> {
    fn load(&self, key: &KeyId) -> Result<Option<u64>, LogError> {
        (**self).load(key)
    }
    fn advance(&self, key: &KeyId, prev: Option<u64>, new: u64) -> Result<(), LogError> {
        (**self).advance(key, prev, new)
    }
}

/// A non-durable log for tests and benchmarks. **Never use it with a real
/// key**: a restart forgets every used index.
#[derive(Default)]
pub struct MemoryIndexLog {
    map: Mutex<std::collections::HashMap<KeyId, u64>>,
    advances: std::sync::atomic::AtomicU64,
}

impl MemoryIndexLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of successful `advance` calls.
    pub fn advances(&self) -> u64 {
        self.advances.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl IndexLog for MemoryIndexLog {
    fn load(&self, key: &KeyId) -> Result<Option<u64>, LogError> {
        Ok(self.map.lock().unwrap().get(key).copied())
    }

    fn advance(&self, key: &KeyId, prev: Option<u64>, new: u64) -> Result<(), LogError> {
        let mut m = self.map.lock().unwrap();
        let cur = m.get(key).copied();
        if cur != prev || prev.is_some_and(|p| new <= p) {
            return Err(LogError::Conflict { current: cur });
        }
        m.insert(*key, new);
        self.advances
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
}

/// Adapter for an application-provided store: two closures with the
/// semantics of [`IndexLog::load`] and [`IndexLog::advance`].
pub struct FnIndexLog<L, A> {
    pub load: L,
    pub advance: A,
}

impl<L, A> IndexLog for FnIndexLog<L, A>
where
    L: Fn(&KeyId) -> Result<Option<u64>, LogError> + Send + Sync,
    A: Fn(&KeyId, Option<u64>, u64) -> Result<(), LogError> + Send + Sync,
{
    fn load(&self, key: &KeyId) -> Result<Option<u64>, LogError> {
        (self.load)(key)
    }
    fn advance(&self, key: &KeyId, prev: Option<u64>, new: u64) -> Result<(), LogError> {
        (self.advance)(key, prev, new)
    }
}

const SLOT: usize = 64;
/// Offset of the second slot: a different sector and page from the first,
/// so a torn write of one slot cannot damage the other.
const SLOT1: u64 = 4096;
const MAGIC: &[u8; 8] = b"XMSSIDX1";

/// A durable single-key log in one small file.
///
/// The file holds two 64-byte slots, at offsets 0 and 4096 (magic, key id,
/// sequence number, high-water mark, truncated SHA-256 checksum). Each
/// `advance` overwrites the slot *not* holding the newest valid record with
/// `pwrite` + `fdatasync`, so a torn write can only damage that slot and
/// the previous value stays readable. The file is locked exclusively
/// (`flock`) for the lifetime of the handle, so a second handle or process
/// cannot open the same log.
///
/// `flock` locks the inode, not the path, so before every write the handle
/// also checks that the path still names its inode and that the file still
/// holds the record it last wrote: a log replaced by rename, unlinked, or
/// overwritten in place (e.g. a backup restored with `cp`) fails with
/// [`LogError::Replaced`] or [`LogError::Conflict`] instead of letting two
/// signers use the same indices.
pub struct FileIndexLog {
    path: PathBuf,
    inner: Mutex<FileInner>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Record {
    key: KeyId,
    seq: u64,
    high: u64,
}

struct FileInner {
    file: File,
    /// Device and inode of the open file.
    id: (u64, u64),
    /// The newest valid record and the slot (0 or 1) holding it.
    cur: Option<(Record, usize)>,
    /// A record whose write failed (it may or may not be in the file).
    failed: Option<Record>,
}

fn slot_offset(slot: usize) -> u64 {
    if slot == 0 { 0 } else { SLOT1 }
}

fn encode_slot(r: &Record) -> [u8; SLOT] {
    let mut b = [0u8; SLOT];
    b[..8].copy_from_slice(MAGIC);
    b[8..40].copy_from_slice(&r.key.0);
    b[40..48].copy_from_slice(&r.seq.to_le_bytes());
    b[48..56].copy_from_slice(&r.high.to_le_bytes());
    let c = sha256::sha256(&b[..56]);
    b[56..].copy_from_slice(&c[..8]);
    b
}

fn decode_slot(b: &[u8]) -> Option<Record> {
    let b = b.get(..SLOT)?;
    if &b[..8] != MAGIC || sha256::sha256(&b[..56])[..8] != b[56..64] {
        return None;
    }
    Some(Record {
        key: KeyId(b[8..40].try_into().unwrap()),
        seq: u64::from_le_bytes(b[40..48].try_into().unwrap()),
        high: u64::from_le_bytes(b[48..56].try_into().unwrap()),
    })
}

/// Picks the newest of the two slots (`None` for an empty file).
fn newest(slots: [Option<Record>; 2], empty: bool) -> Result<Option<(Record, usize)>, LogError> {
    match slots {
        _ if empty => Ok(None),
        [Some(a), Some(b)] => {
            if a.key != b.key {
                return Err(LogError::Corrupt("slots name different keys"));
            }
            let (new, old, slot) = if b.seq > a.seq { (b, a, 1) } else { (a, b, 0) };
            if new.high < old.high {
                return Err(LogError::Corrupt("high-water mark decreased"));
            }
            Ok(Some((new, slot)))
        }
        [Some(a), None] => Ok(Some((a, 0))),
        [None, Some(b)] => Ok(Some((b, 1))),
        [None, None] => Err(LogError::Corrupt("no valid slot")),
    }
}

/// Fsyncs the directory holding `path`, making its entry durable.
fn sync_dir(path: &Path) -> Result<(), LogError> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn lock_file(file: &File) -> Result<(), LogError> {
    file.try_lock().map_err(|e| match e {
        std::fs::TryLockError::WouldBlock => LogError::Locked,
        std::fs::TryLockError::Error(e) => LogError::Io(e),
    })
}

impl FileIndexLog {
    /// Creates a new, empty log file at `path` (fails if it exists) and
    /// locks it. The key's record is written by the first `advance`
    /// ([`crate::Signer::create`]).
    pub fn create(path: impl AsRef<Path>) -> Result<Self, LogError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path.as_ref())?;
        Self::from_file(path.as_ref(), file, false)
    }

    /// Opens and locks an existing log file. A missing file is an error
    /// (`Io` with `NotFound`), so a wrong path or an unmounted volume cannot
    /// pass for a fresh log. An empty file (a crash between [`create`] and
    /// the first record) has no record.
    ///
    /// Before reading, the file and its directory are fsynced, so the record
    /// it resumes from is durable (see `from_file`).
    ///
    /// [`create`]: FileIndexLog::create
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LogError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.as_ref())?;
        Self::from_file(path.as_ref(), file, true)
    }

    fn from_file(path: &Path, mut file: File, existing: bool) -> Result<Self, LogError> {
        lock_file(&file)?;
        if existing {
            // A writer that died between `pwrite` and `fdatasync` leaves its
            // record in the page cache, readable but not durable. Resuming
            // from it, the next advance would overwrite the other slot, the
            // only durable record, and a power loss during that write would
            // recover an older mark than indices already used. So make what
            // we are about to read durable first (and the directory entry,
            // in case the writer died before syncing it after `create`).
            // This assumes a failed writeback is reported by this fsync or
            // left the pages dirty; see docs/XMSS.md.
            file.sync_all()?;
            sync_dir(path)?;
        }
        let m = file.metadata()?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)?;
        let slots = [
            decode_slot(&buf),
            buf.get(SLOT1 as usize..).and_then(decode_slot),
        ];
        let cur = newest(slots, buf.is_empty())?;
        let log = FileIndexLog {
            path: path.to_path_buf(),
            inner: Mutex::new(FileInner {
                file,
                id: (m.dev(), m.ino()),
                cur,
                failed: None,
            }),
        };
        // The path may have been replaced between open and lock.
        log.check(&log.inner.lock().unwrap())?;
        Ok(log)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Checks that the path still names the locked file and that the file
    /// still holds the newest record this handle knows of.
    fn check(&self, g: &FileInner) -> Result<(), LogError> {
        let fm = g.file.metadata()?;
        let pm = match std::fs::metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(LogError::Replaced);
            }
            Err(e) => return Err(e.into()),
        };
        if fm.nlink() == 0 || (pm.dev(), pm.ino()) != g.id {
            return Err(LogError::Replaced);
        }
        let mut b = [[0u8; SLOT]; 2];
        let mut slots = [None; 2];
        for (i, b) in b.iter_mut().enumerate() {
            match g.file.read_exact_at(b, slot_offset(i)) {
                Ok(()) => slots[i] = decode_slot(b),
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
                Err(e) => return Err(e.into()),
            }
        }
        let conflict = |r: Option<Record>| LogError::Conflict {
            current: r.map(|r| r.high),
        };
        match g.cur {
            None => {
                if slots.iter().flatten().any(|r| Some(*r) != g.failed) {
                    return Err(conflict(
                        slots.iter().flatten().copied().max_by_key(|r| r.seq),
                    ));
                }
            }
            Some((cur, slot)) => {
                // The newest record must be intact; the other slot may hold
                // an older record, garbage, our own failed write, or (right
                // after creation) the same record.
                if slots[slot] != Some(cur) {
                    return Err(conflict(slots[slot]));
                }
                if let Some(o) = slots[1 - slot]
                    && o.seq >= cur.seq
                    && o != cur
                    && Some(o) != g.failed
                {
                    return Err(conflict(Some(o)));
                }
            }
        }
        Ok(())
    }
}

impl IndexLog for FileIndexLog {
    fn load(&self, key: &KeyId) -> Result<Option<u64>, LogError> {
        match self.inner.lock().unwrap().cur {
            None => Ok(None),
            Some((r, _)) if r.key == *key => Ok(Some(r.high)),
            Some(_) => Err(LogError::WrongKey),
        }
    }

    fn advance(&self, key: &KeyId, prev: Option<u64>, new: u64) -> Result<(), LogError> {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match (g.cur, prev) {
            (Some((r, _)), _) if r.key != *key => return Err(LogError::WrongKey),
            (Some((r, slot)), Some(p)) if r.high == p && new > p => {
                self.check(&g)?;
                // Overwrite the other slot; after a failed write that is
                // the same slot again, so the newest durable record is
                // never touched.
                let rec = Record {
                    key: *key,
                    seq: r.seq + 1,
                    high: new,
                };
                let target = 1 - slot;
                g.failed = Some(rec);
                g.file
                    .write_all_at(&encode_slot(&rec), slot_offset(target))?;
                g.file.sync_data()?;
                g.failed = None;
                g.cur = Some((rec, target));
            }
            (None, None) => {
                self.check(&g)?;
                // Create: write both slots, then make the file and its
                // directory entry durable.
                let rec = Record {
                    key: *key,
                    seq: 0,
                    high: new,
                };
                g.failed = Some(rec);
                g.file.write_all_at(&encode_slot(&rec), 0)?;
                g.file.write_all_at(&encode_slot(&rec), SLOT1)?;
                g.file.sync_all()?;
                sync_dir(&self.path)?;
                g.failed = None;
                g.cur = Some((rec, 0));
            }
            (cur, _) => {
                return Err(LogError::Conflict {
                    current: cur.map(|c| c.0.high),
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_refuses_invalid_or_inconsistent_slots() {
        let a = Record {
            key: KeyId([1; 32]),
            seq: 1,
            high: 10,
        };
        let wrong_key = Record {
            key: KeyId([2; 32]),
            seq: 2,
            high: 20,
        };
        let backwards = Record {
            seq: 2,
            high: 9,
            ..a
        };
        let mut damaged = encode_slot(&a);
        damaged[56] ^= 1;
        let invalid = [decode_slot(&damaged), decode_slot(&damaged[..SLOT - 1])];
        assert!(matches!(newest(invalid, false), Err(LogError::Corrupt(_))));
        for b in [wrong_key, backwards] {
            for slots in [[Some(a), Some(b)], [Some(b), Some(a)]] {
                assert!(matches!(newest(slots, false), Err(LogError::Corrupt(_))));
            }
        }
    }

    #[test]
    fn failed_file_update_can_retry_its_own_visible_record() {
        let path = std::env::temp_dir().join(format!("xmss-mt-retry-{}.log", std::process::id()));
        let mut log = FileIndexLog::create(&path).unwrap();
        let key = KeyId([3; 32]);
        for (prev, high, seq, offset) in [(None, 4, 0, 0), (Some(4), 8, 1, SLOT1)] {
            // Force a real write error while keeping the original lock alive.
            let reader = File::open(&path).unwrap();
            let locked = std::mem::replace(&mut log.inner.get_mut().unwrap().file, reader);
            assert!(matches!(
                log.advance(&key, prev, high),
                Err(LogError::Io(_))
            ));
            assert_eq!(log.load(&key).unwrap(), prev);

            // Model the ambiguous case where the entire slot is visible
            // despite the I/O error. Only our exact pending record is safe.
            let rec = Record { key, seq, high };
            locked.write_all_at(&encode_slot(&rec), offset).unwrap();
            log.inner.get_mut().unwrap().file = locked;
            log.advance(&key, prev, high).unwrap();
            assert_eq!(log.load(&key).unwrap(), Some(high));
        }
        // The next record matches what we want to write, but this handle
        // has no failed attempt pending. It must belong to another writer.
        let other = Record {
            key,
            seq: 2,
            high: 12,
        };
        let file = &log.inner.get_mut().unwrap().file;
        file.write_all_at(&encode_slot(&other), 0).unwrap();
        assert!(matches!(
            log.advance(&key, Some(8), 12),
            Err(LogError::Conflict { current: Some(12) })
        ));
        assert_eq!(log.load(&key).unwrap(), Some(8));
        drop(log);
        assert_eq!(
            FileIndexLog::open(&path).unwrap().load(&key).unwrap(),
            Some(12)
        );
        std::fs::remove_file(path).unwrap();
    }
}
