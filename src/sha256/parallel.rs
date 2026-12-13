//! Splitting large batches across threads.
//!
//! With the `rayon` feature (default) chunks run on rayon's current pool
//! (the global pool, or the pool the caller is `install`ed in), so calling
//! a threaded planner from inside rayon tasks does not oversubscribe.
//! Measured dispatch overhead on the dev box (warm pool): ~3.6 / 4.0 / 5.0 us
//! for 2 / 4 / 8 chunks, versus 22 / 45 / 88 us for `std::thread::scope`, which
//! is the fallback without the feature.

use super::Cv;

/// Chunk sizes are rounded to a multiple of this: lcm of every kernel's
/// lane count (1, 2, 3, 4, 8, 16, 32), so chunk boundaries fall on full
/// kernel calls whichever kernel the plan uses.
const ALIGN: usize = 96;

fn chunk_len(threads: usize, n: usize) -> usize {
    let chunks = threads.min(n.div_ceil(ALIGN)).max(1);
    n.div_ceil(chunks).div_ceil(ALIGN) * ALIGN
}

/// Runs `f(start, chunk)` over contiguous chunks of `out`, at most
/// `threads` chunks (and so at most `threads` threads busy at once).
#[cfg(feature = "rayon")]
pub(crate) fn run(threads: usize, f: &(dyn Fn(usize, &mut [Cv]) + Sync), out: &mut [Cv]) {
    use rayon::prelude::*;
    let per = chunk_len(threads, out.len());
    out.par_chunks_mut(per)
        .enumerate()
        .for_each(|(i, chunk)| f(i * per, chunk));
}

/// Runs `f(start, chunk)` over contiguous chunks of `out` on up to
/// `threads` threads (the caller's thread included).
#[cfg(not(feature = "rayon"))]
pub(crate) fn run(threads: usize, f: &(dyn Fn(usize, &mut [Cv]) + Sync), out: &mut [Cv]) {
    let per = chunk_len(threads, out.len());
    std::thread::scope(|s| {
        let mut parts = out.chunks_mut(per).enumerate();
        let first = parts.next();
        for (i, chunk) in parts {
            s.spawn(move || f(i * per, chunk));
        }
        if let Some((_, chunk)) = first {
            f(0, chunk);
        }
    });
}
