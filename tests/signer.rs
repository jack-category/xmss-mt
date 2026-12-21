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

//! Signer traversal, state and index-log tests.

use std::collections::HashSet;
use std::sync::Arc;

use xmss_mt::{
    Error, FileIndexLog, FnIndexLog, IndexLog, KeyId, LogError, MemoryIndexLog, Params, SecretKey,
    Signer, SignerConfig, signature_index, verify,
};

fn key(p: Params, tag: u8) -> SecretKey {
    SecretKey::from_seeds(p, &[tag; 32], &[tag ^ 0x55; 32], &[tag ^ 0xaa; 32])
}

fn msg(i: u64) -> Vec<u8> {
    format!("message {i}").into_bytes()
}

/// Intercept writes while keeping the simulated durable state available for restart.
fn with_advance<F>(store: Arc<MemoryIndexLog>, advance: F) -> impl IndexLog
where
    F: Fn(&MemoryIndexLog, &KeyId, Option<u64>, u64) -> Result<(), LogError>
        + Send
        + Sync
        + 'static,
{
    let read = store.clone();
    FnIndexLog {
        load: move |k: &KeyId| read.load(k),
        advance: move |k: &KeyId, prev, new| advance(&store, k, prev, new),
    }
}

/// A signer positioned at `idx` (fresh rebuild): the reference for
/// signatures produced by a long-running signer.
fn fresh_sig(sk: &SecretKey, idx: u64, m: &[u8]) -> Vec<u8> {
    let log = MemoryIndexLog::new();
    log.advance(&sk.public_key().key_id(), None, idx).unwrap();
    let s = Signer::open(
        sk,
        log,
        SignerConfig {
            chain_stride: None,
            ..Default::default()
        },
    )
    .unwrap();
    s.sign(m).unwrap()
}

#[derive(Clone, Copy, Debug)]
enum Maint {
    /// Never run maintenance: every rollover completes synchronously.
    None,
    /// Run all pending maintenance after every signature.
    All,
    /// Run one unit of maintenance after every signature.
    One,
}

/// Signs every index of a tiny key in order and checks each signature
/// against a freshly rebuilt signer, then checks exhaustion.
fn exhaust(p: Params, stride: Option<u8>, maint: Maint) {
    let sk = key(p, 7);
    let pk = sk.public_key();
    let cfg = SignerConfig {
        chain_stride: stride,
        reserve_chunk: 5,
        reserve_low_water: 2,
        ..Default::default()
    };
    let signer = Signer::create(&sk, MemoryIndexLog::new(), cfg).unwrap();
    for i in 0..p.max_signatures() {
        let m = msg(i);
        let sig = signer.sign(&m).unwrap();
        assert_eq!(signature_index(&p, &sig).unwrap(), i);
        verify(&pk, &m, &sig).unwrap_or_else(|e| panic!("{p} {stride:?} {maint:?} idx {i}: {e}"));
        assert_eq!(
            sig,
            fresh_sig(&sk, i, &m),
            "{p} {stride:?} {maint:?} idx {i}"
        );
        match maint {
            Maint::None => {}
            Maint::All => signer.maintain_all(),
            Maint::One => {
                signer.maintain();
            }
        }
    }
    assert!(matches!(signer.sign(b"x"), Err(Error::Exhausted)));
    assert_eq!(signer.remaining(), 0);
}

#[test]
fn exhaust_tiny_keys() {
    // h' = 2: 4 leaves per tree, every signature near a rollover.
    for (h, d) in [(6, 3), (8, 4), (4, 1), (6, 2)] {
        let p = Params::custom(h, d).unwrap();
        for stride in [None, Some(1), Some(4), Some(16)] {
            for maint in [Maint::None, Maint::All, Maint::One] {
                exhaust(p, stride, maint);
            }
        }
    }
}

/// Long sequential run on XMSSMT-SHA2_20/4_256 (h' = 5) crossing layer-0
/// rollovers every 32 signatures and the layer-1 rollover at 1024, with
/// byte comparison against the reference vectors where they exist.
#[test]
fn sequential_20_4_against_vectors() {
    let v: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/vectors/sig_xmssmt_sha2_20_4_256.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let hex = |s: &serde_json::Value| -> Vec<u8> {
        let s = s.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let seed = |k: &str| -> [u8; 32] { hex(&v[k]).try_into().unwrap() };
    let p = Params::XMSSMT_SHA2_20_4_256;
    let sk = SecretKey::from_seeds(p, &seed("sk_seed"), &seed("sk_prf"), &seed("pub_seed"));
    let pk = sk.public_key();
    let mut want = std::collections::HashMap::new();
    for e in v["signatures"].as_array().unwrap() {
        want.entry(e["idx"].as_u64().unwrap())
            .or_insert((hex(&e["msg"]), hex(&e["sig"])));
    }
    let signer = Signer::create(
        &sk,
        MemoryIndexLog::new(),
        SignerConfig {
            chain_stride: Some(2),
            ..Default::default()
        },
    )
    .unwrap();
    let maint = signer.spawn_maintenance();
    let mut matched = 0;
    for i in 0..2100u64 {
        let (m, expect) = match want.get(&i) {
            Some((m, s)) => (m.clone(), Some(s)),
            None => (msg(i), None),
        };
        let sig = signer.sign(&m).unwrap();
        if let Some(s) = expect {
            assert_eq!(&sig, s, "idx {i}");
            matched += 1;
        } else if i % 7 == 0 {
            verify(&pk, &m, &sig).unwrap_or_else(|e| panic!("idx {i}: {e}"));
        }
    }
    drop(maint);
    assert!(matched >= 6, "matched {matched}");
}

#[test]
fn restart_skips_reserved_indices() {
    let p = Params::custom(12, 3).unwrap();
    let sk = key(p, 3);
    let pk = sk.public_key();
    let log = Arc::new(MemoryIndexLog::new());
    let cfg = SignerConfig {
        reserve_chunk: 10,
        reserve_low_water: 3,
        ..Default::default()
    };
    let mut used = HashSet::new();
    let mut last = None;
    {
        let s = Signer::create(&sk, log.clone(), cfg.clone()).unwrap();
        for i in 0..25u64 {
            let sig = s.sign(&msg(i)).unwrap();
            let idx = signature_index(&p, &sig).unwrap();
            assert!(used.insert(idx));
            last = Some(idx);
        }
        assert!(s.reserved_until() > 24);
    }
    let high = log.load(&pk.key_id()).unwrap().unwrap();
    assert!(high > last.unwrap());
    let s = Signer::open(&sk, log.clone(), cfg).unwrap();
    assert_eq!(s.next_index(), high);
    for i in 0..40u64 {
        let m = msg(1000 + i);
        let sig = s.sign(&m).unwrap();
        let idx = signature_index(&p, &sig).unwrap();
        assert!(idx >= high && used.insert(idx), "index {idx} reused");
        verify(&pk, &m, &sig).unwrap();
        s.maintain_all();
    }
}

#[test]
fn unknown_key_state_and_double_create() {
    let p = Params::custom(6, 2).unwrap();
    let sk = key(p, 1);
    assert!(matches!(
        Signer::open(&sk, MemoryIndexLog::new(), SignerConfig::default()),
        Err(Error::UnknownKeyState)
    ));
    let log = Arc::new(MemoryIndexLog::new());
    let _s = Signer::create(&sk, log.clone(), SignerConfig::default()).unwrap();
    assert!(Signer::create(&sk, log.clone(), SignerConfig::default()).is_err());
}

/// A damaged SK_SEED keeps the key id (it is derived from the public key),
/// so the log alone cannot catch it: the signer must check the rebuilt top
/// root before it writes the log or signs.
#[test]
fn damaged_secret_seed_is_refused_before_the_log_moves() {
    let p = Params::custom(6, 2).unwrap();
    let sk = key(p, 9);
    let id = sk.public_key().key_id();
    let mut bytes = sk.to_bytes();
    bytes[17] ^= 1; // first byte of SK_SEED
    let bad = SecretKey::from_bytes(&bytes).unwrap();
    assert_eq!(bad.public_key().key_id(), id);

    let log = Arc::new(MemoryIndexLog::new());
    log.advance(&id, None, 3).unwrap();
    assert!(matches!(
        Signer::open(&bad, log.clone(), SignerConfig::default()),
        Err(Error::KeyMismatch)
    ));
    assert!(matches!(
        Signer::open_with_floor(&bad, log.clone(), SignerConfig::default(), 10),
        Err(Error::KeyMismatch)
    ));
    assert_eq!(log.load(&id).unwrap(), Some(3));
    assert_eq!(log.advances(), 1);

    let fresh = Arc::new(MemoryIndexLog::new());
    assert!(matches!(
        Signer::create(&bad, fresh.clone(), SignerConfig::default()),
        Err(Error::KeyMismatch)
    ));
    assert_eq!(fresh.load(&id).unwrap(), None);

    // The intact key still opens at the unchanged mark.
    let s = Signer::open(&sk, log, SignerConfig::default()).unwrap();
    assert_eq!(s.next_index(), 3);
    let sig = s.sign(b"m").unwrap();
    verify(&sk.public_key(), b"m", &sig).unwrap();
}

#[test]
fn startup_failures_preserve_the_last_committed_mark() {
    let p = Params::custom(10, 2).unwrap();
    let sk = key(p, 20);
    let id = sk.public_key().key_id();
    let store = Arc::new(MemoryIndexLog::new());
    let fail_at = |mark| {
        with_advance(store.clone(), move |store, k, prev, new| {
            if prev == mark {
                return Err(LogError::Io(std::io::Error::other("write failed")));
            }
            store.advance(k, prev, new)
        })
    };
    let cfg = SignerConfig::default();
    assert!(matches!(
        Signer::create(&sk, fail_at(None), cfg.clone()),
        Err(Error::Log(LogError::Io(_)))
    ));
    assert_eq!(store.load(&id).unwrap(), None);

    store.advance(&id, None, 100).unwrap();
    let floor = p.max_signatures() - 2;
    // Raising the floor and reserving the first chunk are separate writes.
    for mark in [100, floor] {
        assert!(matches!(
            Signer::open_with_floor(&sk, fail_at(Some(mark)), cfg.clone(), floor),
            Err(Error::Log(LogError::Io(_)))
        ));
        assert_eq!(store.load(&id).unwrap(), Some(mark));
    }
    // A plain restart must honor the committed floor and clamp the last chunk.
    let s = Signer::open(&sk, store.clone(), cfg.clone()).unwrap();
    assert_eq!(s.next_index(), floor);
    assert_eq!(s.reserved_until(), p.max_signatures());
    for i in floor..p.max_signatures() {
        assert_eq!(signature_index(&p, &s.sign(&msg(i)).unwrap()).unwrap(), i);
        s.maintain_all();
    }
    assert!(matches!(s.sign(b"past end"), Err(Error::Exhausted)));
    drop(s);
    assert!(matches!(
        Signer::open(&sk, store.clone(), cfg),
        Err(Error::Exhausted)
    ));
    assert_eq!(store.load(&id).unwrap(), Some(p.max_signatures()));
    assert_eq!(store.advances(), 3);
}

#[test]
fn reservation_non_blocking_and_background_extension() {
    let p = Params::custom(10, 2).unwrap();
    let sk = key(p, 9);
    let log = Arc::new(MemoryIndexLog::new());
    let cfg = SignerConfig {
        reserve_chunk: 4,
        reserve_low_water: 2,
        block_on_reservation: false,
        ..Default::default()
    };
    let s = Signer::create(&sk, log.clone(), cfg).unwrap();
    for i in 0..4 {
        s.sign(&msg(i)).unwrap();
    }
    // Reservation used up and no maintenance ran: refuse rather than block.
    assert!(matches!(s.sign(b"x"), Err(Error::ReservationUnavailable)));
    assert!(s.maintain());
    assert_eq!(s.reserved_until(), 8);
    // Background extension happens at the low-water mark, ahead of need.
    s.sign(b"a").unwrap();
    s.sign(b"b").unwrap();
    s.sign(b"c").unwrap();
    s.maintain();
    assert_eq!(s.reserved_until(), 12);
    assert_eq!(s.next_index(), 7);
}

#[test]
fn non_blocking_zero_low_water_refills_only_when_empty() {
    let p = Params::custom(10, 2).unwrap();
    let sk = key(p, 15);
    let log = Arc::new(MemoryIndexLog::new());
    let cfg = SignerConfig {
        reserve_chunk: 2,
        reserve_low_water: 0,
        block_on_reservation: false,
        ..Default::default()
    };
    let s = Signer::create(&sk, log.clone(), cfg).unwrap();
    s.sign(b"first").unwrap();
    s.maintain_all();
    assert_eq!(log.advances(), 1);
    s.sign(b"last reserved").unwrap();
    assert!(matches!(
        s.sign(b"wait"),
        Err(Error::ReservationUnavailable)
    ));
    assert_eq!(s.next_index(), 2);
    assert_eq!(log.advances(), 1);

    s.maintain_all();
    assert_eq!(log.load(&sk.public_key().key_id()).unwrap(), Some(4));
    assert_eq!(s.reserved_until(), 4);
    assert_eq!(signature_index(&p, &s.sign(b"retry").unwrap()).unwrap(), 2);
}

#[test]
fn failed_blocking_update_does_not_release_an_index() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let p = Params::custom(10, 2).unwrap();
    for committed in [false, true] {
        let sk = key(p, if committed { 16 } else { 17 });
        let id = sk.public_key().key_id();
        let store = Arc::new(MemoryIndexLog::new());
        let fail = AtomicBool::new(true);
        let log = with_advance(store.clone(), move |store, k, prev, new| {
            if prev == Some(2) && fail.swap(false, Ordering::Relaxed) {
                if committed {
                    // The write succeeded but its acknowledgement was lost.
                    store.advance(k, prev, new)?;
                }
                return Err(LogError::Io(std::io::Error::other("write timed out")));
            }
            store.advance(k, prev, new)
        });
        let cfg = SignerConfig {
            reserve_chunk: 2,
            ..Default::default()
        };
        let s = Signer::create(&sk, log, cfg.clone()).unwrap();
        s.sign(b"first").unwrap();
        s.sign(b"last reserved").unwrap();
        let mut out = vec![0xa5; p.sig_bytes()];
        assert!(matches!(
            s.sign_into(b"pending", &mut out),
            Err(Error::Log(LogError::Io(_)))
        ));
        assert!(out.iter().all(|&b| b == 0xa5));
        assert_eq!((s.next_index(), s.reserved_until()), (2, 2));

        if committed {
            assert_eq!(store.load(&id).unwrap(), Some(4));
            // A retry must still compare against 2. Only a restart can
            // resume at 4, skipping the entire uncertain reservation.
            assert!(matches!(
                s.sign(b"retry"),
                Err(Error::Log(LogError::Conflict { current: Some(4) }))
            ));
            assert!(matches!(s.sign(b"again"), Err(Error::Poisoned)));
            drop(s);
            let s = Signer::open(&sk, store.clone(), cfg).unwrap();
            assert_eq!(s.sign_into(b"restart", &mut out).unwrap(), 4);
            assert_eq!(store.load(&id).unwrap(), Some(6));
            verify(&sk.public_key(), b"restart", &out).unwrap();
        } else {
            assert_eq!(store.load(&id).unwrap(), Some(2));
            assert_eq!(s.sign_into(b"retry", &mut out).unwrap(), 2);
            assert_eq!(store.load(&id).unwrap(), Some(4));
            verify(&sk.public_key(), b"retry", &out).unwrap();
        }
    }
}

#[test]
fn background_update_publishes_only_after_commit() {
    use std::sync::{Mutex, mpsc};
    use std::time::Duration;

    let p = Params::custom(10, 2).unwrap();
    let sk = key(p, 18);
    let store = Arc::new(MemoryIndexLog::new());
    let (started, waiting) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    let resume = Mutex::new(resume);
    let timeout = Duration::from_secs(10);
    let log = with_advance(store.clone(), move |store, k, prev, new| {
        if prev.is_some() {
            started.send((prev, new)).unwrap();
            resume.lock().unwrap().recv_timeout(timeout).unwrap();
        }
        store.advance(k, prev, new)
    });
    let cfg = SignerConfig {
        reserve_chunk: 2,
        reserve_low_water: 2,
        block_on_reservation: false,
        ..Default::default()
    };
    let s = Signer::create(&sk, log, cfg).unwrap();
    s.sign(b"first").unwrap();
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| s.maintain());
        assert_eq!(waiting.recv_timeout(timeout).unwrap(), (Some(2), 4));
        // The last durable index is usable even with storage stalled.
        assert_eq!(signature_index(&p, &s.sign(b"last").unwrap()).unwrap(), 1);
        assert!(matches!(
            s.sign(b"wait"),
            Err(Error::ReservationUnavailable)
        ));
        assert_eq!((s.next_index(), s.reserved_until()), (2, 2));
        assert_eq!(store.load(&sk.public_key().key_id()).unwrap(), Some(2));
        release.send(()).unwrap();
        assert!(worker.join().unwrap());
    });
    assert_eq!(store.load(&sk.public_key().key_id()).unwrap(), Some(4));
    assert_eq!(signature_index(&p, &s.sign(b"retry").unwrap()).unwrap(), 2);
}

#[test]
fn fatal_background_update_poisons_even_with_reserved_indices_left() {
    let p = Params::custom(10, 2).unwrap();
    let sk = key(p, 19);
    for fatal in [
        LogError::Conflict { current: Some(8) },
        LogError::WrongKey,
        LogError::Replaced,
    ] {
        let failure = std::sync::Mutex::new(Some(fatal));
        let log = with_advance(
            Arc::new(MemoryIndexLog::new()),
            move |store, k, prev, new| {
                if prev.is_some() {
                    return Err(failure.lock().unwrap().take().expect("retried fatal error"));
                }
                store.advance(k, prev, new)
            },
        );
        let cfg = SignerConfig {
            reserve_chunk: 2,
            reserve_low_water: 2,
            ..Default::default()
        };
        let s = Signer::create(&sk, log, cfg).unwrap();
        s.sign(b"first").unwrap();
        s.maintain();
        assert!(matches!(s.sign(b"last reserved"), Err(Error::Poisoned)));
        s.maintain_all();
        assert!(matches!(s.sign(b"retry"), Err(Error::Poisoned)));
        assert_eq!((s.next_index(), s.reserved_until()), (1, 2));
    }
}

#[test]
fn conflicting_writer_poisons() {
    let p = Params::custom(10, 2).unwrap();
    let sk = key(p, 11);
    let id = sk.public_key().key_id();
    let log = Arc::new(MemoryIndexLog::new());
    let cfg = SignerConfig {
        reserve_chunk: 3,
        reserve_low_water: 1,
        ..Default::default()
    };
    let s = Signer::create(&sk, log.clone(), cfg).unwrap();
    for i in 0..3 {
        s.sign(&msg(i)).unwrap();
    }
    // Someone else moves the high-water mark (e.g. a second process).
    log.advance(&id, Some(3), 100).unwrap();
    assert!(matches!(
        s.sign(b"x"),
        Err(Error::Log(LogError::Conflict { .. }))
    ));
    assert!(matches!(s.sign(b"y"), Err(Error::Poisoned)));
}

#[test]
fn concurrent_signing_with_background_maintenance() {
    let p = Params::custom(20, 4).unwrap();
    let sk = key(p, 5);
    let pk = sk.public_key();
    let cfg = SignerConfig {
        reserve_chunk: 64,
        reserve_low_water: 32,
        ..Default::default()
    };
    let s = Arc::new(Signer::create(&sk, MemoryIndexLog::new(), cfg).unwrap());
    let _m = s.spawn_maintenance();
    let threads: Vec<_> = (0..4)
        .map(|t| {
            let s = s.clone();
            let pk = pk.clone();
            std::thread::spawn(move || {
                let mut idxs = Vec::new();
                for i in 0..300u64 {
                    let m = msg(t * 1_000_000 + i);
                    let sig = s.sign(&m).unwrap();
                    verify(&pk, &m, &sig).unwrap();
                    idxs.push(signature_index(&p, &sig).unwrap());
                }
                idxs
            })
        })
        .collect();
    let mut all = HashSet::new();
    for t in threads {
        for i in t.join().unwrap() {
            assert!(all.insert(i), "index {i} used twice");
        }
    }
    assert_eq!(all.len(), 1200);
    assert_eq!(*all.iter().max().unwrap(), 1199);
}

#[test]
fn xmss_single_tree() {
    let p = Params::XMSS_SHA2_10_256;
    let sk = key(p, 2);
    let pk = sk.public_key();
    let s = Signer::create(&sk, MemoryIndexLog::new(), SignerConfig::default()).unwrap();
    for i in 0..40u64 {
        let m = msg(i);
        let sig = s.sign(&m).unwrap();
        assert_eq!(sig.len(), 2500);
        verify(&pk, &m, &sig).unwrap();
        if i % 9 == 0 {
            assert_eq!(sig, fresh_sig(&sk, i, &m));
        }
    }
}

fn tmp_path(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("xmss-mt-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("index.log")
}

#[test]
fn index_log_requires_matching_and_increasing_updates() {
    let path = tmp_path("compare-and-set");
    let id = KeyId([1; 32]);
    // Crash between creating the file and writing the first reservation.
    drop(FileIndexLog::create(&path).unwrap());
    let file = FileIndexLog::open(&path).unwrap();
    let mem = MemoryIndexLog::new();
    for log in [&file as &dyn IndexLog, &mem] {
        assert_eq!(log.load(&id).unwrap(), None);
        assert!(matches!(
            log.advance(&id, Some(0), 5),
            Err(LogError::Conflict { current: None })
        ));
        log.advance(&id, None, 5).unwrap();
        for (prev, new) in [(None, 6), (Some(4), 6), (Some(5), 5), (Some(5), 4)] {
            assert!(matches!(
                log.advance(&id, prev, new),
                Err(LogError::Conflict { current: Some(5) })
            ));
            assert_eq!(log.load(&id).unwrap(), Some(5));
        }
    }
    assert_eq!(mem.advances(), 1);
    assert!(matches!(
        file.advance(&KeyId([2; 32]), Some(5), 6),
        Err(LogError::WrongKey)
    ));
    drop(file);
    let file = FileIndexLog::open(&path).unwrap();
    assert_eq!(file.load(&id).unwrap(), Some(5));
    file.advance(&id, Some(5), 6).unwrap();
    drop(file);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn file_index_log() {
    let path = tmp_path("file");
    // 2^12 / 256 = 16: the reservation chunk below is not clamped.
    let p = Params::custom(12, 2).unwrap();
    let sk = key(p, 4);
    let id = sk.public_key().key_id();
    let cfg = SignerConfig {
        reserve_chunk: 16,
        reserve_low_water: 4,
        ..Default::default()
    };
    // `open` never creates a file, `create` never opens an existing one.
    assert!(matches!(
        FileIndexLog::open(&path),
        Err(LogError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound
    ));
    {
        let log = FileIndexLog::create(&path).unwrap();
        assert!(matches!(FileIndexLog::open(&path), Err(LogError::Locked)));
        assert!(matches!(FileIndexLog::create(&path), Err(LogError::Io(_))));
        let s = Signer::create(&sk, log, cfg.clone()).unwrap();
        for i in 0..40 {
            s.sign(&msg(i)).unwrap();
        }
    }
    let mut log = FileIndexLog::open(&path).unwrap();
    assert_eq!(log.load(&id).unwrap(), Some(48));
    assert!(matches!(
        log.load(&key(p, 5).public_key().key_id()),
        Err(LogError::WrongKey)
    ));
    // Simulate a tear in the *next* write, before any index from it
    // has been handed out. Exercise both directions of slot rotation.
    for target in [4096, 0] {
        let high = log.load(&id).unwrap().unwrap();
        let mut torn = std::fs::read(&path).unwrap();
        log.advance(&id, Some(high), high + cfg.reserve_chunk)
            .unwrap();
        drop(log);
        let complete = std::fs::read(&path).unwrap();
        // The record body reached disk but its checksum did not.
        let body = target..target + 56;
        assert_ne!(torn[body.clone()], complete[body.clone()]);
        torn[body.clone()].copy_from_slice(&complete[body]);
        std::fs::write(&path, torn).unwrap();

        log = FileIndexLog::open(&path).unwrap();
        assert_eq!(log.load(&id).unwrap(), Some(high));
        let s = Signer::open(&sk, log, cfg.clone()).unwrap();
        assert_eq!(s.next_index(), high);
        // The retry must repair the damaged slot and preserve the other.
        assert_eq!(std::fs::read(&path).unwrap(), complete);
        for i in high..high + 40 {
            let sig = s.sign(&msg(i)).unwrap();
            assert_eq!(signature_index(&p, &sig).unwrap(), i);
            if i == high {
                verify(&sk.public_key(), &msg(i), &sig).unwrap();
            }
        }
        let want = s.reserved_until();
        drop(s);
        log = FileIndexLog::open(&path).unwrap();
        assert_eq!(log.load(&id).unwrap(), Some(want));
    }
    drop(log);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

/// `flock` locks the inode, not the path: a log replaced by rename (say,
/// an old backup moved into place) or overwritten in place must stop the
/// signer at its next log write instead of letting a second signer reuse
/// indices.
#[test]
fn file_index_log_detects_replacement() {
    let p = Params::custom(12, 2).unwrap();
    let sk = key(p, 6);
    let cfg = SignerConfig {
        chain_stride: None,
        reserve_chunk: 4,
        reserve_low_water: 0,
        ..Default::default()
    };
    // Replaced by rename.
    let path = tmp_path("replace");
    let backup = path.with_extension("bak");
    let s = Signer::create(&sk, FileIndexLog::create(&path).unwrap(), cfg.clone()).unwrap();
    std::fs::copy(&path, &backup).unwrap();
    for i in 0..4 {
        s.sign(&msg(i)).unwrap();
    }
    std::fs::rename(&backup, &path).unwrap();
    assert!(matches!(s.sign(b"x"), Err(Error::Log(LogError::Replaced))));
    assert!(matches!(s.sign(b"y"), Err(Error::Poisoned)));
    drop(s);

    // Unlinked.
    std::fs::remove_file(&path).unwrap();
    let s = Signer::create(&sk, FileIndexLog::create(&path).unwrap(), cfg.clone()).unwrap();
    for i in 0..4 {
        s.sign(&msg(i)).unwrap();
    }
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(s.sign(b"x"), Err(Error::Log(LogError::Replaced))));
    drop(s);

    // Overwritten in place with an older copy (same inode).
    let s = Signer::create(&sk, FileIndexLog::create(&path).unwrap(), cfg).unwrap();
    let old = std::fs::read(&path).unwrap();
    for i in 0..8 {
        s.sign(&msg(i)).unwrap();
    }
    std::fs::write(&path, &old).unwrap();
    assert!(matches!(
        s.sign(b"x"),
        Err(Error::Log(LogError::Conflict { current: Some(4) }))
    ));
    assert!(matches!(s.sign(b"y"), Err(Error::Poisoned)));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

/// A failing log must not make `maintain_all` hang or the maintenance
/// thread spin on the log; signing recovers once the log does.
#[test]
fn log_failure_backs_off() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    let p = Params::custom(20, 4).unwrap();
    let sk = key(p, 8);
    let mem = Arc::new(MemoryIndexLog::new());
    let fail = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicU64::new(0));
    let log = {
        let (fail, calls) = (fail.clone(), calls.clone());
        with_advance(mem.clone(), move |store, k, prev, new| {
            calls.fetch_add(1, Ordering::Relaxed);
            if fail.load(Ordering::Relaxed) {
                Err(LogError::Io(std::io::Error::other("disk on fire")))
            } else {
                store.advance(k, prev, new)
            }
        })
    };
    let cfg = SignerConfig {
        reserve_chunk: 64,
        reserve_low_water: 32,
        block_on_reservation: false,
        ..Default::default()
    };
    let s = Arc::new(Signer::create(&sk, log, cfg).unwrap());
    s.maintain_all();
    fail.store(true, Ordering::Relaxed);
    for i in 0..40 {
        s.sign(&msg(i)).unwrap();
    }
    // Below the low-water mark with a failing log: maintain_all returns.
    let (tx, rx) = std::sync::mpsc::channel();
    let s2 = s.clone();
    std::thread::spawn(move || {
        s2.maintain_all();
        tx.send(()).unwrap();
    });
    rx.recv_timeout(Duration::from_secs(20))
        .expect("maintain_all hung on a failing log");
    // A maintenance thread kicked by every signature retries with backoff.
    let before = calls.load(Ordering::Relaxed);
    let m = s.spawn_maintenance();
    let t0 = Instant::now();
    let mut refused = 0;
    while t0.elapsed() < Duration::from_millis(300) {
        match s.sign(b"m") {
            Ok(_) => {}
            Err(Error::ReservationUnavailable) => refused += 1,
            Err(e) => panic!("{e}"),
        }
    }
    let retries = calls.load(Ordering::Relaxed) - before;
    assert!(refused > 0);
    assert!(retries <= 10, "{retries} log retries in 300 ms");
    // The log recovers: the reservation extends within the backoff cap.
    fail.store(false, Ordering::Relaxed);
    let t0 = Instant::now();
    while s.sign(b"m").is_err() {
        assert!(t0.elapsed() < Duration::from_secs(5), "no recovery");
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(m);
    assert_eq!(
        mem.load(&sk.public_key().key_id()).unwrap(),
        Some(s.reserved_until())
    );
}

#[test]
fn reservation_clamped_for_small_keys() {
    // 2^10 signatures: at most 4 indices per log write, so a restart loses
    // at most 1/256 of the key instead of exhausting it.
    let p = Params::custom(10, 2).unwrap();
    let sk = key(p, 12);
    let log = Arc::new(MemoryIndexLog::new());
    let s = Signer::create(&sk, log.clone(), SignerConfig::default()).unwrap();
    assert_eq!(s.reserved_until(), 4);
    for i in 0..10 {
        s.sign(&msg(i)).unwrap();
        s.maintain_all();
    }
    assert!(s.reserved_until() <= 16);
    drop(s);
    let s = Signer::open(&sk, log, SignerConfig::default()).unwrap();
    assert!(s.next_index() <= 16);
}

#[test]
fn caching_verifier_matches_verify() {
    use xmss_mt::Verifier;
    // h' = 3: 8 signatures per bottom subtree, so the cache is exercised
    // across many subtree boundaries.
    let p = Params::custom(12, 4).unwrap();
    let sk = key(p, 13);
    let pk = sk.public_key();
    let v = Verifier::new(pk.clone());
    let s = Signer::create(&sk, MemoryIndexLog::new(), SignerConfig::default()).unwrap();
    let ib = p.index_bytes();
    let upper_off = ib + 32 + p.layer_bytes();
    let mut prev: Option<(Vec<u8>, Vec<u8>)> = None;
    for i in 0..200u64 {
        let m = msg(i);
        let sig = s.sign(&m).unwrap();
        s.maintain_all();
        assert!(v.verify(&m, &sig).is_ok(), "idx {i}");
        // Second verification of the same subtree hits the cache.
        assert!(v.verify(&m, &sig).is_ok());
        // Tampering anywhere must still be rejected, cached or not.
        for off in [ib + 5, ib + 40, upper_off - 7, upper_off + 3, sig.len() - 1] {
            let mut bad = sig.clone();
            bad[off] ^= 0x10;
            assert!(v.verify(&m, &bad).is_err(), "idx {i} offset {off}");
            assert!(verify(&pk, &m, &bad).is_err());
        }
        assert!(v.verify(b"other message", &sig).is_err());
        // An older signature (previous subtree) still verifies.
        if let Some((pm, ps)) = &prev {
            assert!(v.verify(pm, ps).is_ok());
        }
        if i % 8 == 7 {
            prev = Some((m, sig));
        }
    }
}

#[test]
fn open_with_floor_recovers_lost_log() {
    let p = Params::custom(10, 2).unwrap();
    let sk = key(p, 21);
    let lost = MemoryIndexLog::new();
    let s = Signer::open_with_floor(&sk, lost, SignerConfig::default(), 500).unwrap();
    assert_eq!(s.next_index(), 500);
    let sig = s.sign(b"m").unwrap();
    assert_eq!(signature_index(&p, &sig).unwrap(), 500);
    verify(&sk.public_key(), b"m", &sig).unwrap();
    // A floor below the recorded high-water mark changes nothing.
    let log = Arc::new(MemoryIndexLog::new());
    log.advance(&sk.public_key().key_id(), None, 900).unwrap();
    let s = Signer::open_with_floor(&sk, log, SignerConfig::default(), 100).unwrap();
    assert_eq!(s.next_index(), 900);
    // A floor past the end of the key is refused before anything is written.
    let log = Arc::new(MemoryIndexLog::new());
    assert!(matches!(
        Signer::open_with_floor(&sk, log.clone(), SignerConfig::default(), 1024),
        Err(Error::Exhausted)
    ));
    assert_eq!(log.load(&sk.public_key().key_id()).unwrap(), None);
}

#[test]
fn batch_verify_matches_single() {
    use xmss_mt::{Verifier, verify_batch};
    // Several keys with different parameters, valid and invalid items mixed.
    let sets = [
        Params::custom(12, 4).unwrap(),
        Params::custom(10, 2).unwrap(),
        Params::custom(8, 1).unwrap(),
    ];
    let mut items: Vec<(usize, Vec<u8>, Vec<u8>)> = Vec::new();
    let mut verifiers = Vec::new();
    for (k, &p) in sets.iter().enumerate() {
        let sk = key(p, 30 + k as u8);
        verifiers.push(Verifier::new(sk.public_key()));
        let s = Signer::create(&sk, MemoryIndexLog::new(), SignerConfig::default()).unwrap();
        for i in 0..40u64 {
            let m = msg(i * 10 + k as u64);
            let mut sig = s.sign(&m).unwrap();
            s.maintain_all();
            match i % 5 {
                1 => sig[p.index_bytes() + 40] ^= 1, // bottom layer
                2 => *sig.last_mut().unwrap() ^= 1,  // top layer
                3 => sig.truncate(sig.len() - 1),    // length
                _ => {}
            }
            items.push((k, m, sig));
        }
    }
    // Interleave keys.
    items.sort_by_key(|(k, m, _)| (m.len(), m.clone(), *k));
    let want: Vec<bool> = items
        .iter()
        .map(|(k, m, s)| verify(verifiers[*k].public_key(), m, s).is_ok())
        .collect();
    assert!(want.iter().filter(|&&b| b).count() > 40);
    for round in 0..2 {
        // Round 1 runs with warm Verifier caches.
        let batch: Vec<(&Verifier, &[u8], &[u8])> = items
            .iter()
            .map(|(k, m, s)| (&verifiers[*k], &m[..], &s[..]))
            .collect();
        let got: Vec<bool> = verify_batch(&batch).iter().map(|r| r.is_ok()).collect();
        assert_eq!(got, want, "round {round}");
    }
    assert!(verify_batch(&[]).is_empty());
}

/// Signatures of one bottom subtree share their upper layers; the batch
/// verifies each distinct (key, subtree, bottom root, upper bytes) group
/// once. Groups span Verifiers of the same key, and damage to either layer
/// must still be caught per item.
#[test]
fn batch_verify_shares_upper_layers_within_a_subtree() {
    use xmss_mt::{Verifier, verify_batch};
    let p = Params::custom(10, 2).unwrap();
    let sk = key(p, 40);
    let pk = sk.public_key();
    let s = Signer::create(&sk, MemoryIndexLog::new(), SignerConfig::default()).unwrap();
    let upper = p.index_bytes() + 32 + p.layer_bytes();
    let items: Vec<(Vec<u8>, Vec<u8>)> = (0..24u64)
        .map(|i| {
            let m = msg(i);
            let mut sig = s.sign(&m).unwrap();
            match i % 4 {
                1 => sig[upper + 5] ^= 1,                     // the same upper damage
                2 if i < 12 => sig[upper + 7] ^= 2,           // other upper damage
                3 if i < 8 => sig[p.index_bytes() + 40] ^= 1, // bottom layer
                _ => {}
            }
            (m, sig)
        })
        .collect();
    assert!(
        items
            .iter()
            .all(|(_, s)| p.tree_index(signature_index(&p, s).unwrap(), 0) == 0)
    );
    let want: Vec<bool> = items
        .iter()
        .map(|(m, s)| verify(&pk, m, s).is_ok())
        .collect();
    assert_eq!(want.iter().filter(|&&b| b).count(), 13);
    let vs = [Verifier::new(pk.clone()), Verifier::new(pk.clone())];
    for round in 0..2 {
        // Round 1 runs with warm caches.
        let batch: Vec<(&Verifier, &[u8], &[u8])> = items
            .iter()
            .enumerate()
            .map(|(n, (m, s))| (&vs[n % 2], &m[..], &s[..]))
            .collect();
        let got: Vec<bool> = verify_batch(&batch).iter().map(Result::is_ok).collect();
        assert_eq!(got, want, "round {round}");
    }
    for v in &vs {
        for ((m, s), w) in items.iter().zip(&want) {
            assert_eq!(v.verify(m, s).is_ok(), *w);
        }
    }
}
