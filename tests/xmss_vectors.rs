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

//! Known-answer tests against tests/vectors (xmss-reference, cross-checked
//! with liboqs and others; see tests/vectors/README.md).

use serde_json::Value;
use xmss_mt::hash::{
    Adrs, HashCtx, Node, Scratch, SecretCtx, hash_message, node_from_bytes, node_to_bytes,
    wots_digits,
};
use xmss_mt::params::WOTS_LEN;
use xmss_mt::{MemoryIndexLog, Params, PublicKey, SecretKey, Signer, SignerConfig, tree, verify};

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

fn node(v: &Value) -> Node {
    node_from_bytes(&hex(v))
}

fn nodes(v: &Value) -> Vec<Node> {
    v.as_array().unwrap().iter().map(node).collect()
}

fn adrs(v: &Value) -> Adrs {
    let w = v["words"].as_array().unwrap();
    std::array::from_fn(|i| w[i].as_u64().unwrap() as u32)
}

fn arr32(v: &Value) -> [u8; 32] {
    hex(v).try_into().unwrap()
}

fn params(v: &Value) -> Params {
    Params::from_name(v.as_str().unwrap()).unwrap()
}

#[test]
fn primitives() {
    let p = load("primitives.json");
    let mut s = Scratch::default();
    for e in p["prf"].as_array().unwrap() {
        let key = node(&e["key"]);
        let out = if let Some(idx) = e["idx"].as_u64() {
            SecretCtx::new(&[0; 8], &key).randomizer(idx)
        } else {
            let mut o = [[0; 8]];
            HashCtx::new(&key).prf(&[adrs(&e["addr"])], &mut o, &mut s);
            o[0]
        };
        assert_eq!(out, node(&e["out"]), "prf {}", e["note"]);
    }
    for e in p["prf_keygen"].as_array().unwrap() {
        let m = hex(&e["m"]);
        let ctx = HashCtx::new(&node_from_bytes(&m[..32]));
        assert_eq!(&m[32..], &hex(&e["addr"]["bytes"])[..]);
        let mut o = [[0; 8]];
        SecretCtx::new(&node(&e["key"]), &[0; 8]).wots_sk(
            &ctx,
            &[adrs(&e["addr"])],
            &mut o,
            &mut s,
        );
        assert_eq!(o[0], node(&e["out"]), "prf_keygen {}", e["note"]);
    }
    for e in p["f"].as_array().unwrap() {
        let ctx = HashCtx::new(&node(&e["pub_seed"]));
        let a = adrs(&e["addr"]);
        let mut o = [[0; 8]];
        ctx.f(&[a], &[node(&e["m"])], &mut o, &mut s);
        assert_eq!(o[0], node(&e["out"]), "f {:?}", a);
        if a[6] < 15 {
            let mut v = [node(&e["m"])];
            ctx.chains(&[a], &[a[6] as u8], &[1], &mut v, &mut s, |_, _, _| {});
            assert_eq!(v[0], o[0]);
        }
    }
    for e in p["h"].as_array().unwrap() {
        let ctx = HashCtx::new(&node(&e["pub_seed"]));
        let m = hex(&e["m"]);
        let mut o = [[0; 8]];
        ctx.rand_hash(
            &[adrs(&e["addr"])],
            &[node_from_bytes(&m[..32])],
            &[node_from_bytes(&m[32..])],
            &mut o,
            &mut s,
        );
        assert_eq!(o[0], node(&e["out"]), "h {:?}", adrs(&e["addr"]));
    }
    for e in p["h_msg"].as_array().unwrap() {
        let out = hash_message(
            &node(&e["r"]),
            &node(&e["root"]),
            e["idx"].as_u64().unwrap(),
            &hex(&e["m"]),
        );
        assert_eq!(out, node(&e["out"]));
    }
}

/// L-tree over raw address words (word 5 = height, word 6 = index).
fn ltree_raw(ctx: &HashCtx, base: Adrs, pk: &[Node], s: &mut Scratch) -> Vec<Vec<Node>> {
    let mut row = pk.to_vec();
    let mut rows = Vec::new();
    let mut height = 0;
    while row.len() > 1 {
        let pairs = row.len() / 2;
        let ad: Vec<Adrs> = (0..pairs)
            .map(|i| {
                let mut a = base;
                a[5] = height;
                a[6] = i as u32;
                a
            })
            .collect();
        let l: Vec<Node> = (0..pairs).map(|i| row[2 * i]).collect();
        let r: Vec<Node> = (0..pairs).map(|i| row[2 * i + 1]).collect();
        let mut out = vec![[0; 8]; pairs];
        ctx.rand_hash(&ad, &l, &r, &mut out, s);
        if row.len() % 2 == 1 {
            out.push(*row.last().unwrap());
        }
        rows.push(out.clone());
        row = out;
        height += 1;
    }
    rows
}

#[test]
fn wots() {
    let w = load("wots.json");
    let mut s = Scratch::default();
    for c in w["cases"].as_array().unwrap() {
        let ctx = HashCtx::new(&node(&c["pub_seed"]));
        let sctx = SecretCtx::new(&node(&c["sk_seed"]), &[0; 8]);
        let base = adrs(&c["ots_addr"]);
        let ad: Vec<Adrs> = (0..WOTS_LEN as u32)
            .map(|i| {
                let mut a = base;
                a[5] = i;
                a[6] = 0;
                a[7] = 0;
                a
            })
            .collect();
        let mut sk = vec![[0; 8]; WOTS_LEN];
        sctx.wots_sk(&ctx, &ad, &mut sk, &mut s);
        assert_eq!(sk, nodes(&c["sk"]), "sk: {}", c["comment"]);

        let mut pk = sk.clone();
        ctx.chains(
            &ad,
            &[0; WOTS_LEN],
            &[15; WOTS_LEN],
            &mut pk,
            &mut s,
            |_, _, _| {},
        );
        assert_eq!(pk, nodes(&c["pk"]), "pk: {}", c["comment"]);

        let msg = node(&c["msg"]);
        let digits = wots_digits(&msg);
        let want: Vec<u8> = c["chain_lengths"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_u64().unwrap() as u8)
            .collect();
        assert_eq!(&digits[..], &want[..]);
        let mut sig = sk.clone();
        ctx.chains(&ad, &[0; WOTS_LEN], &digits, &mut sig, &mut s, |_, _, _| {});
        assert_eq!(sig, nodes(&c["sig"]), "sig: {}", c["comment"]);

        let steps: Vec<u8> = digits.iter().map(|d| 15 - d).collect();
        let mut back = sig.clone();
        ctx.chains(&ad, &digits, &steps, &mut back, &mut s, |_, _, _| {});
        assert_eq!(back, pk);

        let rows = ltree_raw(&ctx, adrs(&c["ltree_addr"]), &pk, &mut s);
        let want_rows: Vec<Vec<Node>> = c["ltree_rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(nodes)
            .collect();
        assert_eq!(rows, want_rows, "ltree: {}", c["comment"]);
        assert_eq!(rows.last().unwrap()[0], node(&c["leaf"]));

        // The canonical-address path used by the signer.
        let canonical = base[3] == 0 && base[5..] == [0, 0, 0];
        if canonical {
            let (layer, tr, ots) = (base[0], ((base[1] as u64) << 32) | base[2] as u64, base[4]);
            let (lv, _) = tree::leaves(&ctx, &sctx, layer, tr, ots, 1, None, &mut s);
            assert_eq!(lv[0], node(&c["leaf"]));
            let ws = xmss_mt::wots::sign(&ctx, &sctx, layer, tr, ots, &msg, &mut s);
            assert_eq!(ws, nodes(&c["sig"]));
        }
    }
}

#[test]
fn subtree_h10() {
    let v = load("subtree_h10.json");
    let t = &v["tree"];
    let ctx = HashCtx::new(&node(&t["pub_seed"]));
    let sctx = SecretCtx::new(&node(&t["sk_seed"]), &node(&t["sk_prf"]));
    let (nodes_, _) = tree::full_tree(&ctx, &sctx, 10, 0, 0, None);
    for (k, level) in t["levels"].as_array().unwrap().iter().enumerate() {
        for (i, n) in level.as_array().unwrap().iter().enumerate() {
            assert_eq!(
                nodes_.get(k as u32, i as u32),
                &node(n),
                "level {k} node {i}"
            );
        }
    }
    let mut s = Scratch::default();
    for a in t["auth_paths"].as_array().unwrap() {
        let leaf = a["leaf"].as_u64().unwrap() as u32;
        let auth: Vec<Node> = nodes_.auth_path(leaf).copied().collect();
        assert_eq!(auth, nodes(&a["auth"]));
        let root = tree::root_from_auth(&ctx, 0, 0, leaf, nodes_.get(0, leaf), &auth, &mut s);
        assert_eq!(&root, nodes_.root());
    }
    for r in v["roots"].as_array().unwrap() {
        let th = r["tree_height"].as_u64().unwrap() as u32;
        let (layer, tr) = (
            r["layer"].as_u64().unwrap() as u32,
            r["tree"].as_u64().unwrap(),
        );
        let (n, _) = tree::full_tree(&ctx, &sctx, th, layer, tr, None);
        assert_eq!(
            n.root(),
            &node(&r["root"]),
            "{} layer {layer} tree {tr}",
            r["param"]
        );
    }
}

fn slow(p: &Params) -> bool {
    p.tree_height() > 10
}

#[test]
fn keygen() {
    for k in load("keygen.json")["keys"].as_array().unwrap() {
        let p = params(&k["param"]);
        assert_eq!(
            p.sig_bytes() as u64,
            k["params"]["sig_bytes"].as_u64().unwrap()
        );
        if slow(&p) {
            continue;
        }
        let sk = SecretKey::from_seeds(
            p,
            &arr32(&k["sk_seed"]),
            &arr32(&k["sk_prf"]),
            &arr32(&k["pub_seed"]),
        );
        assert_eq!(sk.public_key().to_bytes().to_vec(), hex(&k["pk"]), "{p}");
        let rt = SecretKey::from_bytes(&sk.to_bytes()).unwrap();
        assert_eq!(rt.public_key(), sk.public_key());
    }
}

#[test]
#[ignore = "h' = 20 top trees take seconds even on 16 cores"]
fn keygen_h20() {
    for k in load("keygen.json")["keys"].as_array().unwrap() {
        let p = params(&k["param"]);
        if slow(&p) {
            let sk = SecretKey::from_seeds(
                p,
                &arr32(&k["sk_seed"]),
                &arr32(&k["sk_prf"]),
                &arr32(&k["pub_seed"]),
            );
            assert_eq!(sk.public_key().to_bytes().to_vec(), hex(&k["pk"]), "{p}");
        }
    }
}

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

#[test]
fn verify_all_signatures() {
    let mut count = 0;
    for f in SIG_FILES {
        let v = load(f);
        let p = params(&v["param"]);
        let pk = PublicKey::from_bytes(p, &hex(&v["pk"])).unwrap();
        let cached = xmss_mt::Verifier::new(pk.clone());
        for e in v["signatures"].as_array().unwrap() {
            let (msg, sig) = (hex(&e["msg"]), hex(&e["sig"]));
            verify(&pk, &msg, &sig).unwrap_or_else(|err| panic!("{f} idx {}: {err}", e["idx"]));
            cached.verify(&msg, &sig).unwrap();
            cached.verify(&msg, &sig).unwrap();
            let mut bad = msg.clone();
            bad.push(0);
            assert!(verify(&pk, &bad, &sig).is_err());
            count += 1;
        }
    }
    assert_eq!(count, 150);
}

/// A signer positioned at `idx`, as after a restart with that high-water mark.
fn signer_at(sk: &SecretKey, idx: u64, cfg: SignerConfig) -> Signer {
    let log = MemoryIndexLog::new();
    use xmss_mt::IndexLog;
    log.advance(&sk.public_key().key_id(), None, idx).unwrap();
    Signer::open(sk, log, cfg).unwrap()
}

fn sign_vectors(files: &[&str], skip_slow: bool) {
    for f in files {
        let v = load(f);
        let p = params(&v["param"]);
        if skip_slow && slow(&p) {
            continue;
        }
        let sk = SecretKey::from_seeds(
            p,
            &arr32(&v["sk_seed"]),
            &arr32(&v["sk_prf"]),
            &arr32(&v["pub_seed"]),
        );
        assert_eq!(sk.public_key().to_bytes().to_vec(), hex(&v["pk"]));
        for (n, e) in v["signatures"].as_array().unwrap().iter().enumerate() {
            let idx = e["idx"].as_u64().unwrap();
            // Alternate cache configurations across vectors.
            let cfg = SignerConfig {
                chain_stride: [Some(1), Some(4), None, Some(16)][n % 4],
                ..Default::default()
            };
            let signer = signer_at(&sk, idx, cfg);
            let sig = signer.sign(&hex(&e["msg"])).unwrap();
            assert_eq!(sig, hex(&e["sig"]), "{f} idx {idx} ({})", e["comment"]);
        }
    }
}

#[test]
fn sign_matches_vectors() {
    sign_vectors(SIG_FILES, true);
}

#[test]
#[ignore = "h' = 20 subtrees take seconds each even on 16 cores"]
fn sign_matches_vectors_h20() {
    sign_vectors(
        &[
            "sig_xmssmt_sha2_40_2_256.json",
            "sig_xmssmt_sha2_60_3_256.json",
        ],
        false,
    );
}

#[test]
fn negative() {
    let v = load("negative.json");
    let (mut rejected, mut accepted) = (0, 0);
    for c in v["cases"].as_array().unwrap() {
        let p = params(&c["param"]);
        let ok = PublicKey::from_bytes(p, &hex(&c["pk"]))
            .map(|pk| {
                let (m, sig) = (hex(&c["msg"]), hex(&c["sig"]));
                let plain = verify(&pk, &m, &sig).is_ok();
                assert_eq!(xmss_mt::Verifier::new(pk).verify(&m, &sig).is_ok(), plain);
                plain
            })
            .unwrap_or(false);
        assert_eq!(
            ok,
            c["valid"].as_bool().unwrap(),
            "{} {}",
            c["param"],
            c["reason"]
        );
        if ok { accepted += 1 } else { rejected += 1 }
    }
    assert_eq!((rejected, accepted), (51, 3));

    // The same cases through one multi-key batch.
    let cases: Vec<_> = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| {
            let pk = PublicKey::from_bytes(params(&c["param"]), &hex(&c["pk"])).ok()?;
            Some((
                xmss_mt::Verifier::new(pk),
                hex(&c["msg"]),
                hex(&c["sig"]),
                c["valid"].as_bool().unwrap(),
            ))
        })
        .collect();
    let batch: Vec<_> = cases
        .iter()
        .map(|(v, m, s, _)| (v, &m[..], &s[..]))
        .collect();
    let got = xmss_mt::verify_batch(&batch);
    for ((_, _, _, valid), r) in cases.iter().zip(&got) {
        assert_eq!(r.is_ok(), *valid);
    }
}

#[test]
fn liboqs_kats() {
    for e in load("liboqs_kats_crosschecked.json")["vectors"]
        .as_array()
        .unwrap()
    {
        let p = params(&e["param"]);
        let pk = PublicKey::from_bytes(p, &hex(&e["pk"])).unwrap();
        verify(&pk, &hex(&e["msg"]), &hex(&e["sig"])).unwrap();
        if slow(&p) {
            continue;
        }
        let sk = SecretKey::from_seeds(
            p,
            &arr32(&e["sk_seed"]),
            &arr32(&e["sk_prf"]),
            &arr32(&e["pub_seed"]),
        );
        assert_eq!(sk.public_key(), pk);
        let signer = signer_at(&sk, e["idx"].as_u64().unwrap(), SignerConfig::default());
        assert_eq!(signer.sign(&hex(&e["msg"])).unwrap(), hex(&e["sig"]), "{p}");
    }
}

#[test]
fn node_bytes_roundtrip() {
    let b: [u8; 32] = std::array::from_fn(|i| i as u8);
    assert_eq!(node_to_bytes(&node_from_bytes(&b)), b);
}
