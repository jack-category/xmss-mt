//! Profiling driver: computes 16-leaf chunks in a loop (the maintenance
//! workload). `perf record cargo run --release --example xmss_leaf_profile`.
use std::time::Instant;

use xmss_mt::hash::{HashCtx, Scratch, SecretCtx};
use xmss_mt::tree::{self, Capture};

fn main() {
    let stride: Option<u8> = std::env::args().nth(1).and_then(|s| s.parse().ok());
    let ctx = HashCtx::new(&[3; 8]);
    let sctx = SecretCtx::new(&[1; 8], &[2; 8]);
    let mut s = Scratch::default();
    let iters = 200u32;
    let t = Instant::now();
    for i in 0..iters {
        let c = tree::chunk(
            &ctx,
            &sctx,
            0,
            7,
            (i % 64) * 16,
            16,
            stride.map(|stride| Capture {
                stride,
                from_leaf: 0,
            }),
            &mut s,
        );
        std::hint::black_box(&c.rows);
    }
    let per_leaf = t.elapsed().as_secs_f64() * 1e6 / (iters * 16) as f64;
    println!(
        "{per_leaf:.1} us/leaf (stride {stride:?}); ideal at 57 cyc/compression, 4.5 GHz: {:.1} us",
        4556.0 * 57.0 / 4500.0
    );
}
