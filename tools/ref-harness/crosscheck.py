#!/usr/bin/env python3
"""Cross-check external vectors against the xmss-reference harness.

  --liboqs-kats DIR   liboqs tests/KATs/sig_stfl/xmss (the .rsp files). For each
                      SHA-256/n=32 set: parse pk/sk/msg/sm, verify sm with the
                      reference verifier, regenerate pk from the seeds in sk, and
                      (for h' <= 10, or with --full) regenerate sm.
  --upstream-vectors BIN   output of reference test/vectors.c (built unmodified
                      by the Makefile as upstream-vectors); its SHAKE128-truncated
                      digests are recomputed from harness output.

The KAT files are untrusted input: run with `python3 -I`, and only hex/decimal
fields are accepted. Writes a JSON summary (--summary) and, for KATs that pass,
a vectors file (--vectors-out).

    taskset -c 8-15 nice -n 19 python3 -I crosscheck.py --harness build/xmss-ref-harness \
        --cache CACHE --liboqs-kats .../liboqs/tests/KATs/sig_stfl/xmss \
        --upstream-output upstream.txt --summary summary.json --vectors-out liboqs.json
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

SETS = {
    "XMSS-SHA2_10_256": ("XMSS-SHA2_10_256.rsp", 10, 1, 1),
    "XMSSMT-SHA2_20/2_256": ("XMSSMT-SHA2_20-2_256.rsp", 20, 2, 1),
    "XMSSMT-SHA2_20/4_256": ("XMSSMT-SHA2_20-4_256.rsp", 20, 4, 2),
    "XMSSMT-SHA2_40/2_256": ("XMSSMT-SHA2_40-2_256.rsp", 40, 2, 3),
    "XMSSMT-SHA2_40/4_256": ("XMSSMT-SHA2_40-4_256.rsp", 40, 4, 4),
    "XMSSMT-SHA2_40/8_256": ("XMSSMT-SHA2_40-8_256.rsp", 40, 8, 5),
    "XMSSMT-SHA2_60/3_256": ("XMSSMT-SHA2_60-3_256.rsp", 60, 3, 6),
    "XMSSMT-SHA2_60/6_256": ("XMSSMT-SHA2_60-6_256.rsp", 60, 6, 7),
    "XMSSMT-SHA2_60/12_256": ("XMSSMT-SHA2_60-12_256.rsp", 60, 12, 8),
}
N = 32
LIBOQS_COMMIT = "53cad902c0e2b9104de2497c0cf2c86d1f6a2b83"
HEX = re.compile(r"^[0-9A-Fa-f]*$")


def run(harness, cache, args):
    key = hashlib.sha256("\0".join(args).encode()).hexdigest()[:32]
    path = os.path.join(cache, key + ".jsonl")
    if os.path.exists(path):
        with open(path) as f:
            return [json.loads(l) for l in f if l.strip()]
    r = subprocess.run([harness] + args, capture_output=True, text=True)
    if r.returncode not in (0, 1):
        raise RuntimeError("harness failed: %s\n%s" % (args[:3], r.stderr))
    with open(path + ".tmp", "w") as f:
        f.write(r.stdout)
    os.rename(path + ".tmp", path)
    return [json.loads(l) for l in r.stdout.splitlines() if l.strip()]


def parse_rsp(path):
    fields = {}
    with open(path, "r", encoding="ascii") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r"^([a-z]+) = (.*)$", line)
            if not m:
                raise ValueError("unexpected line in %s: %r" % (path, line[:40]))
            k, v = m.group(1), m.group(2)
            if k in ("pk", "sk", "seed", "msg", "sm"):
                if not HEX.match(v):
                    raise ValueError("non-hex %s" % k)
                v = v.lower()
            elif k in ("count", "mlen", "smlen", "remain", "max"):
                v = int(v)
            else:
                raise ValueError("unexpected key %s" % k)
            if k in fields:
                raise ValueError("duplicate key %s (multiple KATs per file not expected)" % k)
            fields[k] = v
    return fields


def check_liboqs(a, summary, vectors):
    for name, (fn, h, d, oid) in SETS.items():
        path = os.path.join(a.liboqs_kats, fn)
        raw = open(path, "rb").read()
        k = parse_rsp(path)
        ib = 4 if d == 1 else (h + 7) // 8
        res = {"param": name, "file": fn, "sha256": hashlib.sha256(raw).hexdigest(), "checks": {}}
        c = res["checks"]
        pk = bytes.fromhex(k["pk"])
        sk = bytes.fromhex(k["sk"])
        sm = bytes.fromhex(k["sm"])
        msg = k["msg"]
        c["pk_len"] = len(pk) == 4 + 2 * N
        c["pk_oid"] = int.from_bytes(pk[:4], "big") == oid
        c["sk_oid"] = sk[:4] == pk[:4]
        idx = int.from_bytes(sk[4:4 + ib], "big")
        off = 4 + ib
        sk_seed, sk_prf, root, pub_seed = (sk[off + i * N: off + (i + 1) * N] for i in range(4))
        c["sk_idx_is_0"] = idx == 0
        c["sk_root_eq_pk_root"] = root == pk[4:4 + N]
        c["sk_pub_seed_eq_pk"] = pub_seed == pk[4 + N:]
        c["mlen"] = k["mlen"] == len(msg) // 2
        c["smlen_is_sig_bytes"] = k["smlen"] == len(sm)
        sig_idx = int.from_bytes(sm[:ib], "big")
        c["sig_idx_is_0"] = sig_idx == 0
        res["remain"] = k.get("remain")
        res["max"] = k.get("max")
        res["max_eq_2^h-1"] = k.get("max") == (1 << h) - 1
        # 1. reference verification of the KAT signature
        v = run(a.harness, a.cache, ["verify", "--param", name, "--pk", pk.hex(), "--msg", msg, "--sig", sm.hex()])[0]
        c["ref_verifies_kat_sig"] = v["valid"] is True
        # 2. regenerate pk from the seeds in sk
        seed = (sk_seed + sk_prf + pub_seed).hex()
        kg_args = ["keygen", "--param", name, "--seed", seed] + (["--parallel"] if h // d >= 20 else [])
        kg = run(a.harness, a.cache, kg_args)[0]
        c["ref_keygen_pk_matches"] = kg["pk"] == pk.hex()
        # 3. regenerate the signature
        if h // d <= 10:
            s = run(a.harness, a.cache, ["sign", "--param", name, "--seed", seed, "--root", root.hex(),
                                         "--idx", str(sig_idx), "--msg", msg, "--no-trace"])[0]
            c["ref_sign_matches_kat_sig"] = s["sig"] == sm.hex()
        elif a.full:
            s = run(a.harness, a.cache, ["sign-batch", "--param", name, "--seed", seed, "--root", root.hex(),
                                         "--idx-list", str(sig_idx), "--msg", msg, "--no-trace"])[0]
            c["ref_sign_matches_kat_sig"] = s["sig"] == sm.hex()
        else:
            res["note"] = "signature regeneration skipped (h'=20 subtrees; use --full)"
        res["ok"] = all(c.values())
        summary["liboqs"].append(res)
        print("%-24s %s %s" % (name, "OK " if res["ok"] else "FAIL", {x: y for x, y in c.items() if not y}),
              file=sys.stderr)
        if res["ok"]:
            vectors.append({"param": name, "source_file": fn, "source_sha256": res["sha256"],
                            "sk_seed": sk_seed.hex(), "sk_prf": sk_prf.hex(), "pub_seed": pub_seed.hex(),
                            "pk": pk.hex(), "idx": sig_idx, "msg": msg, "sig": sm.hex(),
                            "sig_regenerated_by_reference": "ref_sign_matches_kat_sig" in c})


def shake10(hexstr):
    return hashlib.shake_128(bytes.fromhex(hexstr)).hexdigest(10)


def check_upstream(a, summary):
    lines = {}
    with open(a.upstream_output) as f:
        for line in f:
            p = line.split()
            lines[(p[0], int(p[1]))] = p[2:]
    out = []
    # XMSS-SHA2_10_256 (oid 1) and XMSSMT-SHA2_20/4_256 (oid 2): default seeds, idx 2^(h-1), msg 0x25
    for kind, oid, name, h in (("XMSS", 1, "XMSS-SHA2_10_256", 10), ("XMSSMT", 2, "XMSSMT-SHA2_20/4_256", 20)):
        s = run(a.harness, a.cache, ["sign", "--param", name, "--idx", str(1 << (h - 1)), "--msg", "25",
                                     "--no-trace"])[0]
        got = [shake10(s["pk"][8:]), shake10(s["sig"])]
        exp = lines[(kind, oid)]
        out.append({"what": "%s %d (%s, idx 2^%d, msg 25)" % (kind, oid, name, h - 1), "expected": exp,
                    "got": got, "ok": got == exp})
    # WOTS+ (oid 1): sk_seed[i]=i, pub_seed[i]=2i, m[i]=3i, addr[i]=5e8*i; leaf uses ots addr2[i]=4e8*i
    seed = bytes(range(32)) + bytes(32) + bytes((2 * i) & 0xff for i in range(32))
    m = bytes((3 * i) & 0xff for i in range(32)).hex()
    a1 = ",".join(str(500000000 * i % (1 << 32)) for i in range(8))
    a2 = ",".join(str(400000000 * i % (1 << 32)) for i in range(8))
    w1 = run(a.harness, a.cache, ["wots", "--param", "XMSS-SHA2_10_256", "--seed", seed.hex(), "--msg", m,
                                  "--ots-addr", a1, "--ltree-addr", a1])[0]
    w2 = run(a.harness, a.cache, ["wots", "--param", "XMSS-SHA2_10_256", "--seed", seed.hex(), "--msg", m,
                                  "--ots-addr", a2, "--ltree-addr", a1])[0]
    got = [shake10("".join(w1["pk"])), shake10("".join(w1["sig"])), shake10(w2["leaf"])]
    exp = lines[("WOTS+", 1)]
    out.append({"what": "WOTS+ 1 (XMSS-SHA2_10_256 params)", "expected": exp, "got": got, "ok": got == exp})
    summary["upstream_test_vectors_c"] = out
    for o in out:
        print("%-50s %s" % (o["what"], "OK" if o["ok"] else "FAIL %s" % o), file=sys.stderr)



# --------------------------------------------------------------------------
# Other external sources (all untrusted text input; hex fields only)
# --------------------------------------------------------------------------

OIDS = {"XMSS-SHA2_10_256": 1, "XMSS-SHA2_16_256": 2, "XMSS-SHA2_20_256": 3}
OIDS.update({n: v[3] for n, v in SETS.items() if n.startswith("XMSSMT")})


def hexfield(v):
    v = v.strip()
    if not HEX.match(v) or len(v) % 2:
        raise ValueError("non-hex field")
    return v.lower()


def ib_of(name):
    if name.startswith("XMSSMT"):
        return (SETS[name][1] + 7) // 8
    return 4


def hprime(name):
    if name in SETS:
        return SETS[name][1] // SETS[name][2]
    return int(name.split("_")[1])


def parse_vec(path):
    """Botan .vec: 'Key = value' lines, a new record starts at 'Params ='."""
    recs, cur = [], None
    with open(path, encoding="ascii") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip() or line.startswith("#"):
                continue
            if line.startswith("["):
                continue
            k, _, v = line.partition(" =")
            k = k.strip()
            v = v.strip()
            if k == "Params":
                cur = {"Params": v}
                recs.append(cur)
            elif cur is not None and re.match(r"^[A-Za-z]+$", k):
                cur[k] = v
            else:
                raise ValueError("unexpected line %r" % line[:40])
    return recs


def botan_name(p):
    if p.startswith("XMSS"):
        return p
    return ("XMSSMT-" if "/" in p else "XMSS-") + p


def ext_result(summary, source, name, what, ok, detail=None):
    e = {"source": source, "param": name, "check": what, "ok": bool(ok)}
    if detail:
        e["detail"] = detail
    summary.setdefault("external", []).append(e)
    if not ok:
        print("EXTERNAL MISMATCH %s %s %s %s" % (source, name, what, detail or ""), file=sys.stderr)


def harness_verify(a, name, pk, msg, sig):
    return run(a.harness, a.cache, ["verify", "--param", name, "--pk", pk, "--msg", msg, "--sig", sig])[0]["valid"]


def harness_regen(a, name, seed, root, idx, msg):
    return run(a.harness, a.cache, ["sign", "--param", name, "--seed", seed, "--root", root, "--idx", str(idx),
                                    "--msg", msg, "--no-trace"])[0]["sig"]


def harness_pk(a, name, seed):
    return run(a.harness, a.cache, ["keygen", "--param", name, "--seed", seed])[0]["pk"]


def check_bc_kat(a, summary):
    src = "bc-test-data xmss_kat.txt"
    msg = b"SP 800-208 known answer".hex()
    blocks, cur = [], None
    with open(a.bc_kat, encoding="ascii") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            k, _, v = line.partition(" = ")
            if k == "type":
                cur = {"type": v}
                blocks.append(cur)
            elif k in ("oid", "seed", "pk", "sig0", "sig1", "sig2"):
                cur[k] = hexfield(v)
            else:
                raise ValueError("unexpected key %r" % k)
    for b in blocks:
        oid = int(b["oid"], 16)
        name = {("XMSS", 1): "XMSS-SHA2_10_256", ("XMSSMT", 1): "XMSSMT-SHA2_20/2_256"}.get((b["type"], oid))
        if not name:
            continue
        pk = "%08x" % oid + b["pk"]
        ext_result(summary, src, name, "keygen pk", harness_pk(a, name, b["seed"]) == pk)
        root = b["pk"][:64]
        for i in range(3):
            sig = b["sig%d" % i]
            ext_result(summary, src, name, "verify sig%d" % i, harness_verify(a, name, pk, msg, sig))
            ext_result(summary, src, name, "regenerate sig%d (idx %d)" % (i, i),
                       harness_regen(a, name, b["seed"], root, i, msg) == sig)


def check_botan(a, summary, d, source, mt):
    pre = "xmssmt_" if mt else "xmss_"
    keygen = "xmssmt_keygen.vec" if mt else "xmss_keygen_reference.vec"
    for r in parse_vec(os.path.join(d, keygen)):
        name = botan_name(r["Params"])
        if name not in OIDS or hprime(name) > 10:
            continue
        seed = hexfield(r["SecretSeed"]) + hexfield(r["SecretPrf"]) + hexfield(r["PublicSeed"])
        ext_result(summary, source, name, "keygen pk", harness_pk(a, name, seed) == hexfield(r["PublicKey"]))
    for r in parse_vec(os.path.join(d, pre + "sig.vec")):
        name = botan_name(r["Params"])
        if name not in OIDS:
            continue
        key = bytes.fromhex(hexfield(r["PrivateKey"]))
        if key[0] == 0x04:  # DER OCTET STRING wrapper
            if key[1] == 0x81:
                key = key[3:3 + key[2]]
            else:
                key = key[2:2 + key[1]]
        ib = ib_of(name)
        base = 4 + 2 * N + ib + 2 * N
        if len(key) not in (base, base + 1):
            ext_result(summary, source, name, "parse private key", False, "len %d" % len(key))
            continue
        method = key[base] if len(key) == base + 1 else None
        root, pub_seed = key[4:4 + N], key[4 + N:4 + 2 * N]
        idx = int.from_bytes(key[4 + 2 * N:4 + 2 * N + ib], "big")
        sk_prf = key[4 + 2 * N + ib:4 + 3 * N + ib]
        sk_seed = key[4 + 3 * N + ib:base]
        pk = (key[:4] + root + pub_seed).hex()
        msg, sig = hexfield(r["Msg"]), hexfield(r["Signature"])
        legacy = (not mt) and method != 2
        tag = " (legacy Botan2x WOTS derivation)" if legacy else ""
        ext_result(summary, source, name, "verify signature" + tag, harness_verify(a, name, pk, msg, sig))
        if not legacy and hprime(name) <= 10:
            seed = (sk_seed + sk_prf + pub_seed).hex()
            ext_result(summary, source, name, "regenerate pk", harness_pk(a, name, seed) == pk)
            sig_idx = int(sig[:2 * ib], 16)
            ext_result(summary, source, name, "regenerate signature (idx %d)" % sig_idx,
                       harness_regen(a, name, seed, root.hex(), sig_idx, msg) == sig)
    for r in parse_vec(os.path.join(d, pre + "verify.vec")):
        name = botan_name(r["Params"])
        if name not in OIDS:
            continue
        ext_result(summary, source, name, "verify (verify.vec)",
                   harness_verify(a, name, hexfield(r["PublicKey"]), hexfield(r["Msg"]), hexfield(r["Signature"])))
    for r in parse_vec(os.path.join(d, pre + "invalid.vec")):
        name = botan_name(r["Params"])
        if name not in OIDS:
            continue
        ext_result(summary, source, name, "reject (invalid.vec)",
                   not harness_verify(a, name, hexfield(r["PublicKey"]), hexfield(r["Msg"]),
                                      hexfield(r["InvalidSignature"])))


def check_openhitls(a, summary):
    src = "openHiTLS test_suite_sdv_eal_xmss.data"
    names = {"CRYPT_XMSS_SHA2_10_256": "XMSS-SHA2_10_256", "CRYPT_XMSSMT_SHA2_20_2_256": "XMSSMT-SHA2_20/2_256"}
    with open(a.openhitls, encoding="ascii") as f:
        for line in f:
            p = line.strip().split(":")
            if len(p) < 3 or p[1] not in names:
                continue
            name, kind = names[p[1]], p[0]
            oid = "%08x" % OIDS[name]
            if kind == "SDV_CRYPTO_XMSS_GENKEY_KAT_TC001":
                seed, exp = hexfield(p[2].strip('"')), hexfield(p[3].strip('"'))
                pk = oid + exp[64:] + exp[:64]   # file has PUB_SEED || root
                ext_result(summary, src, name, "keygen pk", harness_pk(a, name, seed) == pk)
            elif kind == "SDV_CRYPTO_XMSS_SIGN_KAT_TC001":
                idx, key, msg, sig, res = int(p[2]), hexfield(p[3].strip('"')), hexfield(p[4].strip('"')), \
                    hexfield(p[5].strip('"')), p[6]
                if res != "CRYPT_SUCCESS":
                    # signing at idx = 2^h must fail; nothing to compare, just record it
                    ext_result(summary, src, name, "expects %s at idx %d (= 2^h)" % (res, idx),
                               idx == 1 << SETS[name][1])
                    continue
                seed, root = key[:192], key[192:]
                ext_result(summary, src, name, "regenerate signature (idx %d)" % idx,
                           harness_regen(a, name, seed, root, idx, msg) == sig)
            elif kind == "SDV_CRYPTO_XMSS_VERIFY_KAT_TC001":
                key, msg, sig, res = hexfield(p[2].strip('"')), hexfield(p[3].strip('"')), \
                    hexfield(p[4].strip('"')), p[5]
                pk = oid + key[64:] + key[:64]
                ok = harness_verify(a, name, pk, msg, sig)
                ext_result(summary, src, name, "verify -> %s" % res, ok == (res == "CRYPT_SUCCESS"))


def check_fastcore(a, summary):
    """BDS core (xmss_core_fast.c) vs. the generated vectors (plain core)."""
    plan = [("XMSS-SHA2_10_256", 1024), ("XMSSMT-SHA2_20/2_256", 3), ("XMSSMT-SHA2_20/4_256", 34),
            ("XMSSMT-SHA2_40/8_256", 34), ("XMSSMT-SHA2_60/12_256", 34), ("XMSSMT-SHA2_60/6_256", 3)]
    out = []
    for name, count in plan:
        stem = "sig_" + name.lower().replace("-", "_").replace("/", "_") + ".json"
        vec = json.load(open(os.path.join(a.vectors_dir, stem)))
        m32 = [s for s in vec["signatures"] if len(s["msg"]) == 64][0]["msg"]
        want = {s["idx"]: s["sig"] for s in vec["signatures"] if s["msg"] == m32}
        r = subprocess.run([os.path.abspath(a.fastcore), name, str(count), m32], capture_output=True, text=True,
                           check=True)
        rows = [json.loads(l) for l in r.stdout.splitlines()]
        pk = rows[0]["pk"]
        compared, mismatched, last = [], [], None
        for row in rows[1:]:
            if row["idx"] in want:
                (compared if row["sig"] == want[row["idx"]] else mismatched).append(row["idx"])
            if row["idx"] == count - 1:
                last = row
        res = {"param": name, "signed": count, "pk_matches": pk == vec["pk"], "matching_idx": compared,
               "mismatching_idx": mismatched}
        if name == "XMSS-SHA2_10_256":
            # last index 2^h-1: BDS core also wipes the key before signing
            v = run(a.harness, a.cache, ["verify", "--param", name, "--pk", pk, "--msg", m32, "--sig", last["sig"]])[0]
            res["bds_sig_at_2^h-1_index_field"] = last["sig"][:8]
            res["bds_sig_at_2^h-1_verifies"] = v["valid"]
            mismatched = [i for i in mismatched if i != 1023]
        res["ok"] = res["pk_matches"] and not mismatched and len(compared) >= 2
        out.append(res)
        print("fastcore %-24s %s" % (name, res), file=sys.stderr)
    summary["bds_core_vs_vectors"] = out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--harness", required=True)
    ap.add_argument("--cache", required=True)
    ap.add_argument("--liboqs-kats")
    ap.add_argument("--upstream-output")
    ap.add_argument("--full", action="store_true")
    ap.add_argument("--fastcore", help="fastcore-seq binary (BDS core); needs --vectors-dir")
    ap.add_argument("--vectors-dir")
    ap.add_argument("--bc-kat", help="bc-test-data pqc/crypto/xmss/reference/xmss_kat.txt")
    ap.add_argument("--botan", help="dir with Botan xmss_{keygen_reference,sig,verify,invalid}.vec")
    ap.add_argument("--botan-pr", help="dir with Botan PR #5358 xmssmt_{keygen,sig,verify,invalid}.vec")
    ap.add_argument("--openhitls", help="openHiTLS test_suite_sdv_eal_xmss.data")
    ap.add_argument("--summary")
    ap.add_argument("--vectors-out")
    a = ap.parse_args()
    a.harness = os.path.abspath(a.harness)
    os.makedirs(a.cache, exist_ok=True)
    summary = {"liboqs": []}
    vectors = []
    if a.liboqs_kats:
        check_liboqs(a, summary, vectors)
    if a.upstream_output:
        check_upstream(a, summary)
    if a.bc_kat:
        check_bc_kat(a, summary)
    if a.botan:
        check_botan(a, summary, a.botan, "Botan 3.14.1", False)
    if a.botan_pr:
        check_botan(a, summary, a.botan_pr, "Botan PR #5358 (04fcedf8)", True)
    if a.openhitls:
        check_openhitls(a, summary)
    if "external" in summary:
        agg = {}
        for e in summary["external"]:
            k = (e["source"], e["param"])
            agg.setdefault(k, [0, 0])
            agg[k][0 if e["ok"] else 1] += 1
        for (src, prm), (good, bad) in sorted(agg.items()):
            print("external %-40s %-24s pass %3d fail %d" % (src, prm, good, bad), file=sys.stderr)
    if a.fastcore:
        check_fastcore(a, summary)
    if a.summary:
        with open(a.summary, "w") as f:
            json.dump(summary, f, indent=1)
    if a.vectors_out and vectors:
        doc = {
            "schema": "xmss-mt-test-vectors/external-kat/v1",
            "source": {
                "project": "liboqs (Open Quantum Safe)",
                "url": "https://github.com/open-quantum-safe/liboqs/tree/%s/tests/KATs/sig_stfl/xmss" % LIBOQS_COMMIT,
                "tag": "0.17.0",
                "commit": LIBOQS_COMMIT,
                "license": "MIT (liboqs); the XMSS code in liboqs is derived from xmss-reference (CC0)",
            },
            "description": ("One signature per parameter set (index 0, 33-byte message) with random seeds, taken "
                            "from the liboqs KAT .rsp files (pk, sk, msg, sm). Seeds are the SK_SEED/SK_PRF/PUB_SEED "
                            "fields of the liboqs secret key. Every entry was verified by the xmss-reference "
                            "verifier and its pk regenerated from the seeds by xmss-reference keygen; "
                            "sig_regenerated_by_reference=true means the signature was also regenerated "
                            "byte-for-byte by the xmss-reference signer."),
            "vectors": vectors,
        }
        with open(a.vectors_out, "w") as f:
            json.dump(doc, f, indent=1)
            f.write("\n")
    ok = all(r["ok"] for r in summary["liboqs"]) and all(o["ok"] for o in summary.get("upstream_test_vectors_c", [])) \
        and all(o["ok"] for o in summary.get("bds_core_vs_vectors", [])) \
        and all(o["ok"] for o in summary.get("external", []))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
