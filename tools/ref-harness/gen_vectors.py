#!/usr/bin/env python3
"""Generate tests/vectors/*.json from the xmss-reference harness.

Run under low priority on the allowed cores, e.g.

    taskset -c 8-15 nice -n 19 python3 -I gen_vectors.py \
        --harness build/xmss-ref-harness --out ../../tests/vectors \
        --cache /tmp/xmss-cache --jobs 8

Stdlib only. Every harness invocation is cached (keyed by its argv) in
--cache so interrupted runs resume. See README.md / docs/TEST_VECTORS.md.
"""
import argparse
import concurrent.futures as cf
import hashlib
import json
import os
import subprocess
import sys

XMSS_REF_COMMIT = "171ccbd26f098542a67eb5d2b128281c80bd71a6"
XMSS_REF_URL = "https://github.com/XMSS/xmss-reference"

# name -> (h, d)
SETS = {
    "XMSS-SHA2_10_256": (10, 1),
    "XMSSMT-SHA2_20/2_256": (20, 2),
    "XMSSMT-SHA2_20/4_256": (20, 4),
    "XMSSMT-SHA2_40/2_256": (40, 2),
    "XMSSMT-SHA2_40/4_256": (40, 4),
    "XMSSMT-SHA2_40/8_256": (40, 8),
    "XMSSMT-SHA2_60/3_256": (60, 3),
    "XMSSMT-SHA2_60/6_256": (60, 6),
    "XMSSMT-SHA2_60/12_256": (60, 12),
}
MAIN = "XMSSMT-SHA2_60/6_256"
MSG_LENS = [0, 1, 32, 33, 1000]
DEFAULT_MSG_LEN = 32


def file_stem(name):
    return "sig_" + name.lower().replace("-", "_").replace("/", "_")


def msg(length):
    """msg_L = first L bytes of SHAKE128("xmss-mt-vectors msg L")."""
    return hashlib.shake_128(b"xmss-mt-vectors msg %d" % length).hexdigest(length) if length else ""


def rand_idx(name, k, h):
    v = int.from_bytes(hashlib.shake_128(b"xmss-mt-vectors idx %s %d" % (name.encode(), k)).digest(8), "big")
    return v % (1 << h)


def index_plan(name):
    """Returns [(idx, msg_len, comment)] for a parameter set."""
    h, d = SETS[name]
    hp = h // d
    plan = []

    def add(i, c, ml=DEFAULT_MSG_LEN):
        if 0 <= i < (1 << h) and not any(p[0] == i and p[1] == ml for p in plan):
            plan.append((i, ml, c))

    if hp == 20:
        # Each distinct h'=20 subtree costs ~15 CPU-minutes; keep the plan small.
        add(0, "first index")
        add(1, "second index")
        add((1 << hp), "2^h': first leaf of layer-0 tree 1")
        if name.endswith("40/2_256"):
            add((1 << hp) - 1, "2^h'-1: last leaf of layer-0 tree 0")
            add((1 << hp) + 1, "2^h'+1")
        else:
            add(1 << (2 * hp), "2^(2h'): layer-1 tree 1, layer-0 tree 2^h'")
        add((1 << h) - 1, "2^h-1: last valid index")
        for ml in MSG_LENS:
            add(0, "first index, message length %d" % ml, ml)
        return plan

    add(0, "first index")
    add(1, "second index")
    add(2, "third index")
    if d == 1:
        add((1 << h) - 1, "2^h-1: last valid index")
    add((1 << hp) - 1, "2^h'-1: last leaf of layer-0 tree 0")
    add((1 << hp), "2^h': first leaf of layer-0 tree 1")
    add((1 << hp) + 1, "2^h'+1")
    ks = range(2, d) if name == MAIN else sorted({k for k in (2, d - 1) if 2 <= k < d})
    for k in ks:
        add((1 << (k * hp)) - 1, "2^(%dh')-1: last leaf in layers 0..%d" % (k, k - 1))
        add((1 << (k * hp)), "2^(%dh'): layer-%d tree 1, lower layers at leaf 0" % (k, k - 1))
    add(1 << (h - 1), "2^(h-1) (index used by reference test/vectors.c)")
    add((1 << h) - 2, "2^h-2")
    add((1 << h) - 1, "2^h-1: last valid index")
    nrand = 3 if name == MAIN else 2
    rs = [rand_idx(name, k, h) for k in range(nrand)]
    for k, r in enumerate(rs):
        add(r, "pseudo-random index #%d" % k)
    for ml in MSG_LENS:
        add(0, "first index, message length %d" % ml, ml)
        if name == MAIN:
            add(rs[0], "pseudo-random index #0, message length %d" % ml, ml)
    return plan


class Runner:
    def __init__(self, harness, cache):
        self.harness = harness
        self.cache = cache
        os.makedirs(cache, exist_ok=True)

    def run(self, args):
        key = hashlib.sha256("\0".join(args).encode()).hexdigest()[:32]
        path = os.path.join(self.cache, key + ".jsonl")
        if os.path.exists(path):
            with open(path) as f:
                return [json.loads(l) for l in f if l.strip()]
        r = subprocess.run([self.harness] + args, capture_output=True, text=True)
        # `verify` exits 1 for an invalid signature; anything else non-zero is an error
        if r.returncode != 0 and not (args[0] == "verify" and r.returncode == 1):
            raise RuntimeError("harness %s failed (%d): %s" % (" ".join(args), r.returncode, r.stderr))
        out = [json.loads(l) for l in r.stdout.splitlines() if l.strip()]
        with open(path + ".tmp", "w") as f:
            f.write(r.stdout)
        os.rename(path + ".tmp", path)
        return out


def header(kind, extra=None):
    h = {
        "schema": "xmss-mt-test-vectors/%s/v1" % kind,
        "source": {
            "implementation": XMSS_REF_URL,
            "commit": XMSS_REF_COMMIT,
            "harness": "tools/ref-harness (xmss-ref-harness)",
            "license": "CC0-1.0 (xmss-reference); generated data",
        },
        "hash": "SHA-256",
        "n": 32,
        "w": 16,
        "wots_sk_derivation": "NIST SP 800-208: sk[i] = PRF_keygen(SK_SEED, PUB_SEED || ADRS), "
                              "ADRS = OTS address with chainAddress=i, hashAddress=0, keyAndMask=0; "
                              "PRF_keygen(K, M) = SHA-256(toByte(4,32) || K || M)",
        "encoding": "byte strings are lowercase hex; integers are JSON numbers (u64, may exceed 2^53)",
    }
    if extra:
        h.update(extra)
    return h


def dump(path, obj):
    with open(path + ".tmp", "w") as f:
        json.dump(obj, f, indent=1, sort_keys=False)
        f.write("\n")
    os.rename(path + ".tmp", path)
    print("wrote", path, os.path.getsize(path), "bytes", file=sys.stderr)


def strip_common(d):
    for k in ("kind", "params", "sk_seed", "sk_prf", "pub_seed", "pk"):
        d.pop(k, None)
    return d


def gen_prims(R, out):
    d = R.run(["prims"])[0]
    o = header("primitives")
    o["description"] = ("Tweakable hash primitives of RFC 8391 / SP 800-208 for SHA-256, n=32 "
                        "(toByte(x,32) domain-separation prefixes: F=0, H=1, H_msg=2, PRF=3, PRF_keygen=4). "
                        "f/h entries give the derived KEY and BITMASK (PRF(PUB_SEED, ADRS with keyAndMask=0/1/2)) "
                        "and masked_m = m XOR bitmask, so out = SHA-256(toByte(t,32) || key || masked_m).")
    o["seeds"] = {k: d[k] for k in ("sk_seed", "sk_prf", "pub_seed")}
    for k in ("prf", "prf_keygen", "f", "h", "h_msg"):
        o[k] = d[k]
    dump(os.path.join(out, "primitives.json"), o)


def gen_wots(R, out):
    cases = []
    # (param, layer, tree, ots, extra args, comment)
    specs = [
        (MAIN, 0, 0, 0, [], "layer 0, tree 0, leaf 0"),
        (MAIN, 3, 0x123456789, 777, [], "tree address > 32 bits"),
        (MAIN, 5, 0, 1023, [], "top layer of 60/6, last leaf"),
        (MAIN, 0, (1 << 50) - 1, 1023, ["--msg", "00" * 32], "last layer-0 tree of 60/6; all-zero message (max checksum)"),
        (MAIN, 1, 42, 5, ["--msg", "ff" * 32], "all-0xff message (checksum 0)"),
    ]
    for prm, layer, tree, ots, extra, comment in specs:
        d = R.run(["wots", "--param", prm, "--layer", str(layer), "--tree", str(tree), "--ots", str(ots)] + extra)[0]
        d.pop("kind")
        d.pop("params")
        d["comment"] = comment
        cases.append(d)
    # Same inputs as reference test/vectors.c vectors_wots() for XMSS-SHA2_10_256:
    # sk_seed[i]=i, pub_seed[i]=2i, m[i]=3i, addr[i]=500000000*i, ots addr2[i]=400000000*i.
    seed = bytes(range(32)) + bytes(32) + bytes((2 * i) & 0xff for i in range(32))
    m = bytes((3 * i) & 0xff for i in range(32))
    a1 = ",".join(str(500000000 * i % (1 << 32)) for i in range(8))
    a2 = ",".join(str(400000000 * i % (1 << 32)) for i in range(8))
    d = R.run(["wots", "--param", "XMSS-SHA2_10_256", "--seed", seed.hex(), "--msg", m.hex(),
               "--ots-addr", a1, "--ltree-addr", a1])[0]
    d.pop("kind")
    d.pop("params")
    d["comment"] = ("inputs of reference test/vectors.c vectors_wots(); raw (non-canonical) address words; "
                    "leaf uses ltree_addr = ots_addr words (test/vectors.c uses a different ots address for its leaf)")
    d.pop("sk_prf")
    cases.append(d)
    o = header("wots")
    o["description"] = ("WOTS+ (w=16, len=67) key generation, signing and pk-from-signature, plus the L-tree "
                        "compression of the public key into a leaf. chain_lengths = base_w(msg) || checksum digits. "
                        "ltree_rows[k] = node row after L-tree level k (odd last node carried up unhashed).")
    o["cases"] = cases
    dump(os.path.join(out, "wots.json"), o)


def gen_subtree(R, out):
    full = R.run(["subtree", "--param", MAIN, "--layer", "0", "--tree", "0", "--nodes",
                  "--auth", "0,1,2,511,512,1022,1023"])[0]
    full.pop("kind")
    full.pop("params")
    roots = []
    for prm, layer, tree in [(MAIN, 0, 1), (MAIN, 1, 0), (MAIN, 3, 12345), (MAIN, 0, (1 << 50) - 1),
                             (MAIN, 5, 0), ("XMSS-SHA2_10_256", 0, 0), ("XMSSMT-SHA2_20/4_256", 3, 0),
                             ("XMSSMT-SHA2_20/4_256", 1, 1000)]:
        d = R.run(["subtree", "--param", prm, "--layer", str(layer), "--tree", str(tree)])[0]
        roots.append({"param": prm, "tree_height": d["params"]["tree_height"], "layer": layer, "tree": tree,
                      "root": d["root"]})
    o = header("subtree")
    o["description"] = ("One complete height-10 XMSS subtree (XMSSMT-SHA2_60/6_256 layer 0, tree 0, default seeds): "
                        "levels[0] = 1024 leaves, levels[k] = nodes at height k, levels[10] = [root]; "
                        "node (k+1, i) = H(node(k,2i) || node(k,2i+1)) with hash-tree ADRS(layer, tree, height=k, index=i). "
                        "auth_paths: auth[k] = sibling at height k. 'roots' lists roots of other subtrees. "
                        "Note XMSS-SHA2_10_256 with the same seeds has the identical tree (layer 0, tree 0).")
    o["tree"] = full
    o["roots"] = roots
    dump(os.path.join(out, "subtree_h10.json"), o)


def keygen(R, name, seed=None):
    h, d = SETS[name]
    args = ["keygen", "--param", name] + (["--seed", seed] if seed else [])
    if h // d >= 20:
        args.append("--parallel")
    return R.run(args)[0]


def gen_keygen(R, out, pool):
    names = list(SETS)
    res = list(pool.map(lambda n: keygen(R, n), names))
    o = header("keygen")
    o["description"] = ("Public keys from seeds (default seeds SK_SEED=00..1f, SK_PRF=20..3f, PUB_SEED=40..5f). "
                        "pk = OID (4 bytes, big-endian) || root || PUB_SEED (RFC 8391 format). "
                        "sk_ref is the reference implementation's (non-BDS) secret key layout "
                        "OID || idx (index_bytes) || SK_SEED || SK_PRF || root || PUB_SEED; RFC 8391 does not "
                        "standardise a secret-key format.")
    o["keys"] = []
    for n, d in zip(names, res):
        o["keys"].append({"param": n, "params": d["params"], "sk_seed": d["sk_seed"], "sk_prf": d["sk_prf"],
                          "pub_seed": d["pub_seed"], "root": d["root"], "pk": d["pk"], "sk_ref": d["sk_ref"],
                          "generator": d.get("generator")})
    dump(os.path.join(out, "keygen.json"), o)
    return {n: d for n, d in zip(names, res)}


def gen_sigs(R, out, pool, name, kg):
    h, d = SETS[name]
    hp = h // d
    plan = index_plan(name)
    root = kg["root"]
    if hp >= 20:
        args = ["sign-batch", "--param", name, "--root", root,
                "--idx-list", ",".join(str(p[0]) for p in plan),
                "--msg", ",".join(msg(p[1]) or "-" for p in plan)]
        res = R.run(args)
        cmd = ["xmss-ref-harness"] + args
        how = ("sign-batch: reference prf/hash_message/wots_sign + auth paths from a node table built with "
               "reference gen_leaf_wots/thash_h; every signature verified by the unmodified reference "
               "xmssmt_core_sign_open (h'=20 subtrees are too slow to rebuild per signature)")
    else:
        jobs = [["sign", "--param", name, "--root", root, "--idx", str(i), "--msg", msg(ml)] for i, ml, _ in plan]
        res = list(pool.map(lambda a: R.run(a)[0], jobs))
        cmd = ["xmss-ref-harness", "sign", "--param", name, "--root", root, "--idx", "<idx>", "--msg", "<msg hex>"]
        how = ("reference signer xmssmt_core_sign (xmss_core.c) with the index written into the secret key; "
               "verified by the reference xmssmt_core_sign_open")
    sigs = []
    for (i, ml, comment), r in zip(plan, res):
        assert r["idx"] == i and r["msg"] == msg(ml) and r["ref_verify"] is True
        assert r["pk"] == kg["pk"]
        e = {"idx": i, "comment": comment, "msg": r["msg"], "sig": r["sig"], "trace": r["trace"]}
        if r.get("signed_with_last_index_workaround"):
            e["note"] = ("reference xmssmt_core_sign() wipes the key before signing at idx 2^h-1 and emits an "
                         "invalid signature; generated with the harness workaround (full_height+1 for the "
                         "exhaustion check only) and verified by the reference verifier")
        sigs.append(e)
    o = header("signatures")
    o["description"] = ("XMSS/XMSS^MT signatures (RFC 8391 byte format: idx (index_bytes, big-endian) || R || "
                        "d x (WOTS+ sig || auth path)). msg_L = first L bytes of SHAKE128(\"xmss-mt-vectors msg L\"). "
                        "trace = values recomputed during verification: R, msg_digest = H_msg(R || root || "
                        "toByte(idx,32), M), per layer: tree/leaf_index, wots_msg (digest or root of the layer "
                        "below), leaf_node (L-tree output) and root (subtree root); last root == pk root.")
    o["generation"] = {"method": how, "command": " ".join(cmd)}
    o["param"] = name
    o["params"] = res[0]["params"]
    o["sk_seed"] = kg["sk_seed"]
    o["sk_prf"] = kg["sk_prf"]
    o["pub_seed"] = kg["pub_seed"]
    o["pk"] = kg["pk"]
    o["signatures"] = sigs
    dump(os.path.join(out, file_stem(name) + ".json"), o)
    return o


def flip(hexstr, byte_off, mask=0x01):
    b = bytearray(bytes.fromhex(hexstr))
    b[byte_off] ^= mask
    return b.hex()


def gen_negative(R, out, sigfiles):
    cases = []

    for name in ("XMSSMT-SHA2_20/2_256", MAIN, "XMSS-SHA2_10_256"):
        o = sigfiles[name]
        prm = o["params"]
        n, ib, wl, th, d = prm["n"], prm["index_bytes"], prm["len"], prm["tree_height"], prm["d"]
        wots_bytes = wl * n
        base = [s for s in o["signatures"] if s["idx"] not in (0,) and len(s["msg"]) == 64][0]
        pk, m, sig = o["pk"], base["msg"], base["sig"]
        L = ib + n  # start of layer 0
        top = ib + n + (d - 1) * (wots_bytes + th * n)
        neg = [
            ("signature index field changed (idx+1)", pk, m,
             (int(sig[:2 * ib], 16) + 1).to_bytes(ib, "big").hex() + sig[2 * ib:]),
            ("bit flip in R", pk, m, flip(sig, ib)),
            ("bit flip in first WOTS+ chain value of layer 0", pk, m, flip(sig, L)),
            ("bit flip in last WOTS+ chain value (checksum chain) of top layer", pk, m, flip(sig, top + wots_bytes - 1, 0x80)),
            ("bit flip in first auth-path node of layer 0", pk, m, flip(sig, L + wots_bytes)),
            ("bit flip in last auth-path node of top layer", pk, m, flip(sig, top + wots_bytes + th * n - 1)),
            ("message changed (one bit)", pk, flip(m, 0), sig),
            ("message extended by one byte", pk, m + "00", sig),
            ("message empty", pk, "", sig),
            ("pk root changed", flip(pk, 4), m, sig),
            ("pk PUB_SEED changed", flip(pk, 4 + n), m, sig),
            ("signature truncated by one byte", pk, m, sig[:-2]),
            ("signature with one extra byte", pk, m, sig + "00"),
        ]
        h = prm["h"]
        if ib * 8 > h:
            # index >= 2^h but < 2^(8*index_bytes): must be rejected
            bad = (int(sig[:2 * ib], 16) | (1 << h)).to_bytes(ib, "big").hex()
            neg.append(("signature index >= 2^h (bit h set in index field)", pk, m, bad + sig[2 * ib:]))
            neg.append(("signature index all-ones (2^(8*index_bytes)-1)", pk, m, "ff" * ib + sig[2 * ib:]))
        if name != "XMSS-SHA2_10_256":
            # swap two layers' WOTS signatures / auth paths (d >= 2)
            chunk = 2 * (wots_bytes + th * n)
            s0 = 2 * L
            layers = [sig[s0 + i * chunk: s0 + (i + 1) * chunk] for i in range(d)]
            layers[0], layers[1] = layers[1], layers[0]
            neg.append(("layers 0 and 1 swapped", pk, m, sig[:s0] + "".join(layers)))
        other = [s for s in o["signatures"] if s["idx"] != base["idx"] and s["msg"] == m][0]
        neg.append(("valid signature for a different index (idx field kept)", pk, m,
                    sig[:2 * ib] + other["sig"][2 * ib:]))
        for reason, pk2, m2, sig2 in neg:
            r = R.run(["verify", "--param", name, "--pk", pk2, "--msg", m2 or "", "--sig", sig2])[0]
            assert r["valid"] is False, (name, reason)
            cases.append({"param": name, "reason": reason, "base_idx": base["idx"], "pk": pk2, "msg": m2,
                          "sig": sig2, "valid": False})
        # positive control
        r = R.run(["verify", "--param", name, "--pk", pk, "--msg", m, "--sig", sig])[0]
        assert r["valid"] is True
        cases.append({"param": name, "reason": "positive control (unmodified)", "base_idx": base["idx"],
                      "pk": pk, "msg": m, "sig": sig, "valid": True})
    # OID / parameter mismatch: a 20/2 pk presented under 20/4
    o = sigfiles["XMSSMT-SHA2_20/2_256"]
    s = o["signatures"][0]
    r = R.run(["verify", "--param", "XMSSMT-SHA2_20/4_256", "--pk", o["pk"], "--msg", s["msg"] or "",
               "--sig", s["sig"]])[0]
    assert r["valid"] is False
    cases.append({"param": "XMSSMT-SHA2_20/4_256", "reason": "pk OID (20/2) does not match parameter set (20/4)",
                  "pk": o["pk"], "msg": s["msg"], "sig": s["sig"], "valid": False})
    o2 = header("negative")
    o2["description"] = ("Verification test cases; all but the positive controls must be rejected. Each was "
                         "checked against the reference verifier (xmssmt_core_sign_open) via "
                         "`xmss-ref-harness verify` (wrong-length signatures are rejected by the harness "
                         "before calling the reference, which takes sig||msg as one buffer).")
    o2["cases"] = cases
    dump(os.path.join(out, "negative.json"), o2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--harness", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--cache", required=True)
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--parts", default="prims,wots,subtree,keygen,sigs,negative")
    ap.add_argument("--sets", default=",".join(SETS))
    ap.add_argument("--print-plan", action="store_true")
    a = ap.parse_args()
    if a.print_plan:
        for n in SETS:
            print(n, [(p[0], p[1]) for p in index_plan(n)])
        return
    os.makedirs(a.out, exist_ok=True)
    R = Runner(os.path.abspath(a.harness), a.cache)
    parts = a.parts.split(",")
    sets = a.sets.split(",")
    with cf.ThreadPoolExecutor(a.jobs) as pool:
        if "prims" in parts:
            gen_prims(R, a.out)
        if "wots" in parts:
            gen_wots(R, a.out)
        if "subtree" in parts:
            gen_subtree(R, a.out)
        kgs = None
        if "keygen" in parts or "sigs" in parts or "negative" in parts:
            if "keygen" in parts:
                kgs = gen_keygen(R, a.out, pool)
            else:
                kgs = {n: keygen(R, n) for n in sets}
        sigfiles = {}
        if "sigs" in parts:
            for n in sets:
                sigfiles[n] = gen_sigs(R, a.out, pool, n, kgs[n])
        if "negative" in parts:
            for n in ("XMSSMT-SHA2_20/2_256", MAIN, "XMSS-SHA2_10_256"):
                if n not in sigfiles:
                    sigfiles[n] = gen_sigs(R, a.out, pool, n, kgs[n])
            gen_negative(R, a.out, sigfiles)


if __name__ == "__main__":
    main()
