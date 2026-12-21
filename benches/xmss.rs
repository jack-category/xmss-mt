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

//! XMSS^MT benchmarks: `cargo bench --bench xmss [-- <params name>]`.
//!
//! Reports key generation, signer startup (cache rebuild), signing latency
//! per chain-cache stride (with maintenance done between signatures, so this
//! is the critical path), maintenance cost per signature, and verification.
//! Use `RAYON_NUM_THREADS` to control parallel keygen/rebuild.

use std::time::{Duration, Instant};

use xmss_mt::{IndexLog, MemoryIndexLog, Params, SecretKey, Signer, SignerConfig, verify};

fn pct(v: &mut [Duration], p: f64) -> Duration {
    v.sort();
    v[((v.len() - 1) as f64 * p).round() as usize]
}

fn us(d: Duration) -> f64 {
    d.as_secs_f64() * 1e6
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with("--"))
        .collect();
    let params: Vec<Params> = if args.is_empty() {
        vec![Params::XMSSMT_SHA2_60_6_256, Params::XMSSMT_SHA2_60_12_256]
    } else {
        args.iter()
            .map(|a| Params::from_name(a).unwrap_or_else(|| panic!("unknown params {a}")))
            .collect()
    };
    let threads = std::env::var("RAYON_NUM_THREADS").unwrap_or_else(|_| "default".into());
    println!("rayon threads: {threads}");
    for p in params {
        bench(p);
    }
}

fn bench(p: Params) {
    println!("\n== {p} (sig {} bytes) ==", p.sig_bytes());
    let t = Instant::now();
    let sk = SecretKey::from_seeds(p, &[1; 32], &[2; 32], &[3; 32]);
    println!(
        "keygen (top tree):                 {:>10.2} ms",
        t.elapsed().as_secs_f64() * 1e3
    );
    let pk = sk.public_key();

    // Startup at a mid-tree index (worst-ish case: every layer mid-tree).
    let start = (p.max_signatures() / 3) | 1;
    for stride in [None, Some(16), Some(4), Some(2), Some(1)] {
        let log = MemoryIndexLog::new();
        log.advance(&pk.key_id(), None, start).unwrap();
        let cfg = SignerConfig {
            chain_stride: stride,
            reserve_chunk: 1 << 20,
            ..Default::default()
        };
        let t = Instant::now();
        let signer = Signer::open(&sk, log, cfg).unwrap();
        let open = t.elapsed();
        signer.maintain_all();
        // Warm up.
        for i in 0..64u64 {
            signer.sign(&i.to_le_bytes()).unwrap();
            signer.maintain_all();
        }
        let n = 2 * p.leaves_per_tree() as usize + 100;
        let mut lat = Vec::with_capacity(n);
        let mut slow = Vec::new();
        let mut maint = Duration::ZERO;
        let msg = [0x5au8; 64];
        let mut sig = vec![0u8; p.sig_bytes()];
        for _ in 0..n {
            let t = Instant::now();
            let idx = signer.sign_into(&msg, &mut sig).unwrap();
            let e = t.elapsed();
            lat.push(e);
            slow.push((idx % p.leaves_per_tree() as u64, e));
            let t = Instant::now();
            signer.maintain_all();
            maint += t.elapsed();
        }
        let label = match stride {
            None => "none".to_string(),
            Some(s) => format!("s={s}"),
        };
        println!(
            "chain cache {label:>5}: open {:>8.1} ms | sign p50 {:>7.2} us  p99 {:>7.2} us  max {:>8.1} us | maintenance {:>7.1} us/sig",
            open.as_secs_f64() * 1e3,
            us(pct(&mut lat, 0.5)),
            us(pct(&mut lat, 0.99)),
            us(pct(&mut lat, 1.0)),
            us(maint) / n as f64,
        );
        assert!(verify(&pk, &msg, &sig).is_ok());
        let p50 = pct(&mut lat.clone(), 0.5);
        let outliers: Vec<(u64, u32)> = slow
            .iter()
            .filter(|(_, e)| *e > 3 * p50)
            .map(|&(l, e)| (l, us(e) as u32))
            .take(12)
            .collect();
        if !outliers.is_empty() {
            println!("    > 3x p50 (bottom-tree leaf, us): {outliers:?}");
        }
    }

    // Verification.
    let log = MemoryIndexLog::new();
    log.advance(&pk.key_id(), None, start).unwrap();
    let signer = Signer::open(&sk, log, SignerConfig::default()).unwrap();
    let sigs: Vec<(Vec<u8>, Vec<u8>)> = (0..64u64)
        .map(|i| {
            let m = i.to_le_bytes().to_vec();
            let s = signer.sign(&m).unwrap();
            signer.maintain_all();
            (m, s)
        })
        .collect();
    let mut lat = Vec::new();
    for _ in 0..8 {
        for (m, s) in &sigs {
            let t = Instant::now();
            assert!(verify(&pk, m, s).is_ok());
            lat.push(t.elapsed());
        }
    }
    println!(
        "verify (full):     p50 {:>8.1} us  p99 {:>8.1} us",
        us(pct(&mut lat, 0.5)),
        us(pct(&mut lat, 0.99))
    );
    let v = xmss_mt::Verifier::new(pk.clone());
    let mut lat = Vec::new();
    for _ in 0..8 {
        for (m, s) in &sigs {
            let t = Instant::now();
            assert!(v.verify(m, s).is_ok());
            lat.push(t.elapsed());
        }
    }
    println!(
        "verify (Verifier, upper layers cached): p50 {:>8.1} us  p99 {:>8.1} us  (first per subtree is full)",
        us(pct(&mut lat, 0.5)),
        us(pct(&mut lat, 0.99))
    );

    // Batch verification: 64 signatures from 8 signers, cold and warm caches.
    let keys: Vec<SecretKey> = (0..8u8)
        .map(|i| SecretKey::from_seeds(p, &[i; 32], &[i + 1; 32], &[i + 2; 32]))
        .collect();
    let mut items = Vec::new();
    for sk in &keys {
        let log = MemoryIndexLog::new();
        log.advance(&sk.public_key().key_id(), None, start).unwrap();
        let s = Signer::open(sk, log, SignerConfig::default()).unwrap();
        for i in 0..8u64 {
            let m = i.to_le_bytes().to_vec();
            items.push((
                xmss_mt::Verifier::new(sk.public_key()),
                m.clone(),
                s.sign(&m).unwrap(),
            ));
            s.maintain_all();
        }
    }
    for label in ["cold", "warm", "warm"] {
        let fresh: Vec<_> = items
            .iter()
            .map(|(v, m, s)| (xmss_mt::Verifier::new(v.public_key().clone()), m, s))
            .collect();
        let use_fresh = label == "cold";
        let batch: Vec<(&xmss_mt::Verifier, &[u8], &[u8])> = if use_fresh {
            fresh.iter().map(|(v, m, s)| (v, &m[..], &s[..])).collect()
        } else {
            items.iter().map(|(v, m, s)| (v, &m[..], &s[..])).collect()
        };
        let t = Instant::now();
        let r = xmss_mt::verify_batch(&batch);
        let e = t.elapsed();
        assert!(r.iter().all(|r| r.is_ok()));
        println!(
            "verify_batch 64 sigs / 8 keys ({label} caches): {:>8.1} us per signature",
            us(e) / 64.0
        );
    }
}
