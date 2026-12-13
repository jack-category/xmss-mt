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
use std::os::unix::fs::FileExt;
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
const MAGIC: &[u8; 8] = b"XMSSIDX1";

/// A durable single-key log in one small file.
///
/// The file holds two 64-byte slots (magic, key id, sequence number,
/// high-water mark, checksum). Each `advance` overwrites the older slot with
/// `pwrite` + `fdatasync`, so a torn write can only damage the slot being
/// written and the previous value stays readable. The file is locked
/// exclusively (`flock`) for the lifetime of the handle, so a second process
/// cannot open the same key's log.
pub struct FileIndexLog {
    path: PathBuf,
    inner: Mutex<FileInner>,
}

struct FileInner {
    file: File,
    /// Key, sequence number and value of the newest valid slot.
    cur: Option<(KeyId, u64, u64)>,
}

fn encode_slot(key: &KeyId, seq: u64, high: u64) -> [u8; SLOT] {
    let mut b = [0u8; SLOT];
    b[..8].copy_from_slice(MAGIC);
    b[8..40].copy_from_slice(&key.0);
    b[40..48].copy_from_slice(&seq.to_le_bytes());
    b[48..56].copy_from_slice(&high.to_le_bytes());
    let c = sha256::sha256(&b[..56]);
    b[56..].copy_from_slice(&c[..8]);
    b
}

fn decode_slot(b: &[u8]) -> Option<(KeyId, u64, u64)> {
    if b.len() < SLOT || &b[..8] != MAGIC || sha256::sha256(&b[..56])[..8] != b[56..64] {
        return None;
    }
    Some((
        KeyId(b[8..40].try_into().unwrap()),
        u64::from_le_bytes(b[40..48].try_into().unwrap()),
        u64::from_le_bytes(b[48..56].try_into().unwrap()),
    ))
}

impl FileIndexLog {
    /// Opens (creating if needed) the log file at `path` and locks it.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LogError> {
        let path = path.as_ref().to_path_buf();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;
        file.try_lock().map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => LogError::Locked,
            std::fs::TryLockError::Error(e) => LogError::Io(e),
        })?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)?;
        let cur = if buf.is_empty() {
            None
        } else {
            let a = decode_slot(&buf);
            let b = buf.get(SLOT..).and_then(decode_slot);
            let best = match (a, b) {
                (Some(a), Some(b)) => {
                    if a.0 != b.0 {
                        return Err(LogError::Corrupt("slots name different keys"));
                    }
                    let (new, old) = if a.1 > b.1 { (a, b) } else { (b, a) };
                    if new.2 < old.2 {
                        return Err(LogError::Corrupt("high-water mark decreased"));
                    }
                    new
                }
                (Some(x), None) | (None, Some(x)) => x,
                (None, None) => return Err(LogError::Corrupt("no valid slot")),
            };
            Some(best)
        };
        Ok(FileIndexLog {
            path,
            inner: Mutex::new(FileInner { file, cur }),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl IndexLog for FileIndexLog {
    fn load(&self, key: &KeyId) -> Result<Option<u64>, LogError> {
        match self.inner.lock().unwrap().cur {
            None => Ok(None),
            Some((k, _, high)) if k == *key => Ok(Some(high)),
            Some(_) => Err(LogError::WrongKey),
        }
    }

    fn advance(&self, key: &KeyId, prev: Option<u64>, new: u64) -> Result<(), LogError> {
        let mut g = self.inner.lock().unwrap();
        match (g.cur, prev) {
            (Some((k, _, _)), _) if k != *key => return Err(LogError::WrongKey),
            (Some((_, seq, high)), Some(p)) if high == p && new > p => {
                let slot = encode_slot(key, seq + 1, new);
                g.file.write_all_at(&slot, ((seq + 1) % 2) * SLOT as u64)?;
                g.file.sync_data()?;
                g.cur = Some((*key, seq + 1, new));
            }
            (None, None) => {
                // Create: write both slots, then make the file and its
                // directory entry durable.
                let mut both = [0u8; 2 * SLOT];
                both[..SLOT].copy_from_slice(&encode_slot(key, 0, new));
                both[SLOT..].copy_from_slice(&encode_slot(key, 0, new));
                g.file.write_all_at(&both, 0)?;
                g.file.sync_all()?;
                let dir = self
                    .path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                File::open(dir)?.sync_all()?;
                g.cur = Some((*key, 0, new));
            }
            (cur, _) => {
                return Err(LogError::Conflict {
                    current: cur.map(|c| c.2),
                });
            }
        }
        Ok(())
    }
}
