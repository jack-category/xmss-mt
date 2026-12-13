//! Signer traversal, state and index-log tests.

use std::collections::HashSet;
use std::sync::Arc;

use xmss_mt::{
    Error, FileIndexLog, IndexLog, LogError, MemoryIndexLog, Params, SecretKey, Signer,
    SignerConfig, signature_index, verify,
};

fn key(p: Params, tag: u8) -> SecretKey {
    SecretKey::from_seeds(p, &[tag; 32], &[tag ^ 0x55; 32], &[tag ^ 0xaa; 32])
}

fn msg(i: u64) -> Vec<u8> {
    format!("message {i}").into_bytes()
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
    let high = {
        let log = FileIndexLog::open(&path).unwrap();
        let high = log.load(&id).unwrap().unwrap();
        assert!((40..=48).contains(&high), "high {high}");
        assert!(matches!(
            log.load(&key(p, 5).public_key().key_id()),
            Err(LogError::WrongKey)
        ));
        high
    };
    // A torn write damages at most the slot being written: corrupt the
    // newer slot and the older value must still load.
    let mut bytes = std::fs::read(&path).unwrap();
    let newer = {
        let seq = |o: usize| u64::from_le_bytes(bytes[o + 40..o + 48].try_into().unwrap());
        if seq(0) > seq(4096) { 0 } else { 4096 }
    };
    bytes[newer + 50] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    let log = FileIndexLog::open(&path).unwrap();
    let older = log.load(&id).unwrap().unwrap();
    assert_eq!(older, high - 16);
    let s = Signer::open(&sk, log, cfg).unwrap();
    assert_eq!(s.next_index(), older);
    let sig = s.sign(b"after torn write").unwrap();
    verify(&sk.public_key(), b"after torn write", &sig).unwrap();
    // Keep signing past several more log writes: they must go to the
    // damaged slot, never over the only intact one.
    for i in 0..40 {
        s.sign(&msg(100 + i)).unwrap();
    }
    let want = s.reserved_until();
    drop(s);
    assert_eq!(
        FileIndexLog::open(&path).unwrap().load(&id).unwrap(),
        Some(want)
    );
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
    use xmss_mt::FnIndexLog;

    let p = Params::custom(20, 4).unwrap();
    let sk = key(p, 8);
    let mem = Arc::new(MemoryIndexLog::new());
    let fail = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicU64::new(0));
    let log = {
        let (m1, m2, fail, calls) = (mem.clone(), mem.clone(), fail.clone(), calls.clone());
        FnIndexLog {
            load: move |k: &xmss_mt::KeyId| m1.load(k),
            advance: move |k: &xmss_mt::KeyId, prev, new| {
                calls.fetch_add(1, Ordering::Relaxed);
                if fail.load(Ordering::Relaxed) {
                    Err(LogError::Io(std::io::Error::other("disk on fire")))
                } else {
                    m2.advance(k, prev, new)
                }
            },
        }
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
fn forked_child_cannot_sign() {
    let p = Params::custom(10, 2).unwrap();
    let sk = key(p, 14);
    let s = Signer::create(&sk, MemoryIndexLog::new(), SignerConfig::default()).unwrap();
    let mut sig = vec![0u8; p.sig_bytes()];
    s.sign_into(b"before", &mut sig).unwrap();
    // SAFETY: the child only signs (which must fail) and exits.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let reserved = s.reserved_until();
        let ok = matches!(s.sign_into(b"child", &mut sig), Err(Error::Poisoned));
        // Maintenance in the child must not touch the parent's log.
        while s.maintain() {}
        let ok = ok && s.reserved_until() == reserved;
        unsafe { libc::_exit(if ok { 0 } else { 1 }) };
    }
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    s.sign_into(b"parent", &mut sig).unwrap();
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
