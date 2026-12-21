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

//! Verifier hardening, on the signatures in tests/vectors (all nine
//! parameter sets).
//!
//! * Every bit of a valid signature and public key matters: flipping any one
//!   makes every verification path reject. The index field's spare high bits
//!   are no exception (the range check rejects them).
//! * Structured mutations of valid signatures are rejected: spliced, swapped
//!   or duplicated nodes and layers, other indices, randomizers and messages,
//!   wrong lengths.
//! * `verify`, `Verifier::verify` with a cold and a warm cache, and
//!   `verify_batch` (multi-key, warm and cold) agree on every input.

use rayon::prelude::*;
use serde_json::Value;
use xmss_mt::params::{N, WOTS_LEN};
use xmss_mt::{Error, Params, PublicKey, Verifier, verify, verify_batch};

const SIG_FILES: &[&str] = &[
    "sig_xmss_sha2_10_256.json",
    "sig_xmssmt_sha2_20_2_256.json",
    "sig_xmssmt_sha2_20_4_256.json",
    "sig_xmssmt_sha2_40_2_256.json",
    "sig_xmssmt_sha2_40_4_256.json",
    "sig_xmssmt_sha2_40_8_256.json",
    "sig_xmssmt_sha2_60_3_256.json",
    "sig_xmssmt_sha2_60_6_256.json",
    "sig_xmssmt_sha2_60_12_256.json",
];

fn load(name: &str) -> Value {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Vector {
    idx: u64,
    msg: Vec<u8>,
    sig: Vec<u8>,
}

/// One key and its vectors, with two Verifiers whose caches hold recently
/// verified valid signatures: `warm` for `Verifier::verify` and
/// `warm_batch` for `verify_batch`. They are kept apart because each path
/// fills the cache with its own code: sharing one Verifier, a cache entry
/// written by one path can mask a bug in the other.
struct Key {
    pk: PublicKey,
    warm: Verifier,
    warm_batch: Verifier,
    vectors: Vec<Vector>,
}

impl Key {
    /// Makes sure `x` is cached in both warm Verifiers.
    fn warm_up(&self, x: &Vector) {
        self.warm.verify(&x.msg, &x.sig).unwrap();
        verify_batch(&[(&self.warm_batch, &x.msg[..], &x.sig[..])])
            .pop()
            .unwrap()
            .unwrap();
    }
}

fn keys() -> Vec<Key> {
    SIG_FILES
        .iter()
        .map(|f| {
            let v = load(f);
            let p = Params::from_name(v["param"].as_str().unwrap()).unwrap();
            let pk = PublicKey::from_bytes(p, &hex(&v["pk"])).unwrap();
            let vectors: Vec<Vector> = v["signatures"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| Vector {
                    idx: e["idx"].as_u64().unwrap(),
                    msg: hex(&e["msg"]),
                    sig: hex(&e["sig"]),
                })
                .collect();
            let key = Key {
                warm: Verifier::new(pk.clone()),
                warm_batch: Verifier::new(pk.clone()),
                pk,
                vectors,
            };
            for x in &key.vectors {
                key.warm_up(x);
            }
            key
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Expect {
    Valid,
    /// `Error::InvalidLength`.
    BadLength,
    /// `Error::InvalidSignature`.
    Invalid,
}

fn check(what: &str, path: &str, want: Expect, got: &Result<(), Error>) {
    let ok = match want {
        Expect::Valid => got.is_ok(),
        Expect::BadLength => matches!(got, Err(Error::InvalidLength)),
        Expect::Invalid => matches!(got, Err(Error::InvalidSignature)),
    };
    assert!(ok, "{what}: {path} returned {got:?}, expected {want:?}");
}

/// The vector whose index has the most even mix of zero and one bits (both
/// auth-path orders at every layer), and the one with the highest index.
fn flip_vectors(key: &Key) -> [&Vector; 2] {
    let h = key.pk.params.h as i64;
    let mixed = key
        .vectors
        .iter()
        .min_by_key(|x| ((2 * x.idx.count_ones() as i64 - h).abs(), u64::MAX - x.idx))
        .unwrap();
    let max = key.vectors.iter().max_by_key(|x| x.idx).unwrap();
    [mixed, max]
}

/// Flips bit `b` of byte `i` for each `(i, b)` of `flips` and checks that
/// every path rejects the result.
///
/// Every batch also carries the valid signature, so a cached or grouped
/// upper layer cannot vouch for a flip. Each flip goes through two batches:
/// one on the warm Verifier (the valid signature is a cache hit) and one on
/// a fresh Verifier (it is verified in full and represents its upper-layer
/// group).
fn check_flips(key: &Key, x: &Vector, flips: &[(usize, u8)]) {
    key.warm_up(x);
    let p = key.pk.params;
    flips.par_chunks(32).for_each(|chunk| {
        let sigs: Vec<Vec<u8>> = chunk
            .iter()
            .map(|&(i, b)| {
                let mut s = x.sig.clone();
                s[i] ^= 1 << b;
                s
            })
            .collect();
        let cold = Verifier::new(key.pk.clone());
        let batches = [
            ("warm verify_batch", &key.warm_batch),
            ("cold verify_batch", &cold),
        ]
        .map(|(name, v)| {
            let mut items = vec![(v, &x.msg[..], &x.sig[..])];
            items.extend(sigs.iter().map(|s| (v, &x.msg[..], &s[..])));
            let mut r = verify_batch(&items);
            check(&format!("{p} idx {}", x.idx), name, Expect::Valid, &r[0]);
            (name, r.split_off(1))
        });
        for (n, (&(i, b), s)) in chunk.iter().zip(&sigs).enumerate() {
            let what = format!("{p} idx {} byte {i} bit {b}", x.idx);
            check(
                &what,
                "verify",
                Expect::Invalid,
                &verify(&key.pk, &x.msg, s),
            );
            check(
                &what,
                "warm Verifier",
                Expect::Invalid,
                &key.warm.verify(&x.msg, s),
            );
            for (name, r) in &batches {
                check(&what, name, Expect::Invalid, &r[n]);
            }
        }
    });
    key.warm_up(x);
}

#[test]
fn every_field_of_a_signature_matters() {
    // Every bit of the index and randomizer, and the first and last byte of
    // every node (the bit cycles with the node). Every slice boundary of the
    // encoding (index, randomizer, layers, nodes) is next to one of these
    // bytes, so a slice that ends one byte early or starts one byte late in
    // any path is caught.
    let mut count = 0;
    for key in keys() {
        let x = flip_vectors(&key)[0];
        let head = key.pk.params.index_bytes() + N;
        let mut flips: Vec<(usize, u8)> = (0..head)
            .flat_map(|i| (0..8).map(move |b| (i, b)))
            .collect();
        for (n, start) in (head..x.sig.len()).step_by(N).enumerate() {
            flips.push((start, (n % 8) as u8));
            flips.push((start + N - 1, ((n + 4) % 8) as u8));
        }
        count += flips.len();
        check_flips(&key, x, &flips);
    }
    assert_eq!(count, 9024);
}

#[test]
#[ignore = "1.6 M flipped signatures through four paths: ~3 min on 16 cores, ~50 CPU-minutes"]
fn every_bit_of_a_signature_matters() {
    for key in keys() {
        for x in flip_vectors(&key) {
            let flips: Vec<(usize, u8)> = (0..x.sig.len())
                .flat_map(|i| (0..8).map(move |b| (i, b)))
                .collect();
            check_flips(&key, x, &flips);
        }
    }
}

#[test]
fn every_bit_of_a_public_key_matters() {
    for key in keys() {
        let x = flip_vectors(&key)[0];
        let bytes = key.pk.to_bytes();
        (0..bytes.len() * 8).into_par_iter().for_each(|bit| {
            let mut b = bytes;
            b[bit / 8] ^= 1 << (bit % 8);
            let what = format!("{} idx {}, public key bit {bit}", key.pk.params, x.idx);
            match PublicKey::from_bytes(key.pk.params, &b) {
                // The OID.
                Err(Error::UnknownOid(_)) if bit < 32 => {}
                Err(e) => panic!("{what}: {e}"),
                Ok(pk) => {
                    assert!(bit >= 32, "{what}: OID accepted");
                    let cold = Verifier::new(pk.clone());
                    let batch = verify_batch(&[(&cold, &x.msg[..], &x.sig[..])]);
                    check(
                        &what,
                        "verify",
                        Expect::Invalid,
                        &verify(&pk, &x.msg, &x.sig),
                    );
                    check(
                        &what,
                        "Verifier",
                        Expect::Invalid,
                        &cold.verify(&x.msg, &x.sig),
                    );
                    check(&what, "verify_batch", Expect::Invalid, &batch[0]);
                }
            }
        });
    }
}

/// splitmix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// One input to check: (key, description, message, signature, expected).
type Case = (usize, String, Vec<u8>, Vec<u8>, Expect);

fn set_index(sig: &mut [u8], ib: usize, idx: u64) {
    for (i, b) in sig[..ib].iter_mut().enumerate() {
        *b = (idx >> (8 * (ib - 1 - i))) as u8;
    }
}

/// Valid signatures and mutations of them, for key `k`.
fn cases(k: usize, key: &Key, rng: &mut Rng) -> Vec<Case> {
    let p = key.pk.params;
    let ib = p.index_bytes();
    let lb = p.layer_bytes();
    let body = ib + N;
    let nodes = p.d as usize * (WOTS_LEN + p.tree_height() as usize);
    let node = |n: usize| body + n * N..body + (n + 1) * N;
    let mut out: Vec<Case> = Vec::new();
    for (xi, x) in key.vectors.iter().enumerate() {
        let mut push = |what: &str, msg: Vec<u8>, sig: Vec<u8>, want: Expect| {
            let what = format!("{p} idx {} (vector {xi}): {what}", x.idx);
            out.push((k, what, msg, sig, want));
        };
        push("valid", x.msg.clone(), x.sig.clone(), Expect::Valid);

        // Other messages.
        let mut m = x.msg.clone();
        m.push(0);
        push(
            "message with a byte appended",
            m,
            x.sig.clone(),
            Expect::Invalid,
        );
        let mut m = x.msg.clone();
        match m.first_mut() {
            Some(b) => *b ^= 1,
            None => m.push(0),
        }
        push(
            "message with a bit flipped",
            m,
            x.sig.clone(),
            Expect::Invalid,
        );
        if !x.msg.is_empty() {
            let m = x.msg[..x.msg.len() - 1].to_vec();
            push(
                "message with its last byte dropped",
                m,
                x.sig.clone(),
                Expect::Invalid,
            );
        }

        // Lengths.
        let s = x.sig[..x.sig.len() - 1].to_vec();
        push("signature truncated", x.msg.clone(), s, Expect::BadLength);
        let mut s = x.sig.clone();
        s.push(0);
        push("signature extended", x.msg.clone(), s, Expect::BadLength);
        push(
            "empty signature",
            x.msg.clone(),
            Vec::new(),
            Expect::BadLength,
        );

        // Random content behind a valid index.
        let mut s = rng.bytes(x.sig.len());
        s[..ib].copy_from_slice(&x.sig[..ib]);
        push(
            "random bytes after the index",
            x.msg.clone(),
            s,
            Expect::Invalid,
        );

        // Rearranged nodes and layers.
        for _ in 0..2 {
            let (a, b) = (rng.below(nodes), rng.below(nodes));
            if x.sig[node(a)] == x.sig[node(b)] {
                continue;
            }
            let mut s = x.sig.clone();
            for (i, j) in node(a).zip(node(b)) {
                s.swap(i, j);
            }
            push(
                &format!("nodes {a} and {b} swapped"),
                x.msg.clone(),
                s,
                Expect::Invalid,
            );
            let mut s = x.sig.clone();
            s.copy_within(node(a), node(b).start);
            push(
                &format!("node {a} copied over node {b}"),
                x.msg.clone(),
                s,
                Expect::Invalid,
            );
        }
        if p.d >= 2 {
            let (a, b) = (0, 1 + rng.below(p.d as usize - 1));
            let mut s = x.sig.clone();
            let (lo, hi) = s[body..].split_at_mut(b * lb);
            lo[a * lb..(a + 1) * lb].swap_with_slice(&mut hi[..lb]);
            push(
                &format!("layers {a} and {b} swapped"),
                x.msg.clone(),
                s,
                Expect::Invalid,
            );
        }

        // Other indices.
        let max = p.max_signatures();
        let mut other = x.idx;
        while other == x.idx {
            other = rng.next() % max;
        }
        let next_tree = (x.idx + (1 << p.tree_height())) % max;
        for (what, i) in [
            ("random other index", other),
            ("same leaf, next subtree", next_tree),
        ] {
            if i != x.idx {
                let mut s = x.sig.clone();
                set_index(&mut s, ib, i);
                push(what, x.msg.clone(), s, Expect::Invalid);
            }
        }
        if 8 * ib as u32 > p.h {
            let mut s = x.sig.clone();
            set_index(&mut s, ib, max + x.idx);
            push("index out of range", x.msg.clone(), s, Expect::Invalid);
        }

        // Pieces of other signatures of the same key.
        for _ in 0..2 {
            let y = &key.vectors[rng.below(key.vectors.len())];
            if y.idx == x.idx {
                continue;
            }
            let pieces = [
                ("randomizer", ib..body),
                ("bottom layer", body..body + lb),
                ("upper layers", body + lb..x.sig.len()),
            ];
            for (what, r) in pieces {
                // Signatures of one subtree share their upper layers.
                if x.sig[r.clone()] != y.sig[r.clone()] {
                    let mut s = x.sig.clone();
                    s[r.clone()].copy_from_slice(&y.sig[r]);
                    push(
                        &format!("{what} of idx {}", y.idx),
                        x.msg.clone(),
                        s,
                        Expect::Invalid,
                    );
                }
            }
            if y.msg != x.msg {
                let what = format!("signature of idx {} over this message", y.idx);
                push(&what, x.msg.clone(), y.sig.clone(), Expect::Invalid);
            }
        }
    }
    out
}

#[test]
fn structured_mutations_are_rejected_by_every_path() {
    let keys = keys();
    let mut rng = Rng(0x5eed);
    let mut all: Vec<Case> = Vec::new();
    for (k, key) in keys.iter().enumerate() {
        all.extend(cases(k, key, &mut rng));
    }
    // Interleave keys, valid and invalid inputs for the batches.
    for i in (1..all.len()).rev() {
        all.swap(i, rng.below(i + 1));
    }

    all.par_iter().for_each(|(k, what, msg, sig, want)| {
        let key = &keys[*k];
        check(what, "verify", *want, &verify(&key.pk, msg, sig));
        check(
            what,
            "cold Verifier",
            *want,
            &Verifier::new(key.pk.clone()).verify(msg, sig),
        );
        check(what, "warm Verifier", *want, &key.warm.verify(msg, sig));
    });

    let cold: Vec<Verifier> = keys.iter().map(|k| Verifier::new(k.pk.clone())).collect();
    for (name, vs) in [
        (
            "warm verify_batch",
            keys.iter().map(|k| &k.warm_batch).collect::<Vec<_>>(),
        ),
        ("cold verify_batch", cold.iter().collect()),
    ] {
        let items: Vec<_> = all
            .iter()
            .map(|(k, _, msg, sig, _)| (vs[*k], &msg[..], &sig[..]))
            .collect();
        for ((_, what, _, _, want), r) in all.iter().zip(verify_batch(&items)) {
            check(what, name, *want, &r);
        }
    }

    let kinds = |e: Expect| all.iter().filter(|c| c.4 == e).count();
    let (valid, bad_len, invalid) = (
        kinds(Expect::Valid),
        kinds(Expect::BadLength),
        kinds(Expect::Invalid),
    );
    eprintln!("{valid} valid, {bad_len} bad lengths, {invalid} other invalid inputs");
    assert_eq!(valid, 150);
    assert_eq!(bad_len, 3 * 150);
    assert!(invalid > 15 * 150, "{invalid}");
}
