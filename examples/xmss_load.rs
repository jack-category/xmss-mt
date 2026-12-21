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

//! Paced signing load with background maintenance threads.
//!
//! `cargo run --release --example xmss_load -- [rate/s ...]`
//! Env: MAINT_THREADS (default 1), STRIDE (default 4, 0 = no chain cache),
//! SECS (default 2).
use std::time::{Duration, Instant};

use xmss_mt::{IndexLog, MemoryIndexLog, Params, SecretKey, Signer, SignerConfig};

fn main() {
    let rates: Vec<u64> = std::env::args()
        .skip(1)
        .filter_map(|a| a.parse().ok())
        .collect();
    let rates = if rates.is_empty() {
        vec![1000, 5000, 10000, 20000]
    } else {
        rates
    };
    let env = |k: &str, d: u64| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    let threads = env("MAINT_THREADS", 1);
    let stride = match env("STRIDE", 4) {
        0 => None,
        s => Some(s as u8),
    };
    let secs = env("SECS", 2);
    let p = Params::XMSSMT_SHA2_60_6_256;
    let sk = SecretKey::from_seeds(p, &[1; 32], &[2; 32], &[3; 32]);
    println!("{p}, chain stride {stride:?}, {threads} maintenance thread(s), {secs} s per rate");
    for rate in rates {
        let log = MemoryIndexLog::new();
        log.advance(&sk.public_key().key_id(), None, 1 << 40)
            .unwrap();
        let cfg = SignerConfig {
            chain_stride: stride,
            ..Default::default()
        };
        let signer = Signer::open(&sk, log, cfg).unwrap();
        signer.maintain_all();
        let handles: Vec<_> = (0..threads).map(|_| signer.spawn_maintenance()).collect();
        let period = Duration::from_secs_f64(1.0 / rate as f64);
        let mut lat = Vec::new();
        let mut sig = vec![0u8; p.sig_bytes()];
        let t0 = Instant::now();
        let mut next = t0;
        while t0.elapsed() < Duration::from_secs(secs) {
            while Instant::now() < next {
                std::hint::spin_loop();
            }
            let t = Instant::now();
            signer.sign_into(b"vote", &mut sig).unwrap();
            lat.push(t.elapsed());
            next += period;
        }
        let achieved = lat.len() as f64 / t0.elapsed().as_secs_f64();
        drop(handles);
        lat.sort();
        let q = |f: f64| lat[((lat.len() - 1) as f64 * f) as usize].as_secs_f64() * 1e6;
        println!(
            "target {rate:>6}/s achieved {achieved:>8.0}/s | p50 {:>6.2} us  p99 {:>6.2} us  p99.9 {:>7.2} us  max {:>8.1} us",
            q(0.5),
            q(0.99),
            q(0.999),
            q(1.0)
        );
    }
}
