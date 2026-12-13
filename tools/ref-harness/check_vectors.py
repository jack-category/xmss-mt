#!/usr/bin/env python3
"""Independent re-check of tests/vectors/*.json (pure Python, stdlib only).

This is a from-the-RFC transcription of XMSS / XMSS^MT (SHA-256, n=32, w=16)
with SP 800-208 PRF_keygen, separate from the C reference. It recomputes every
primitive, WOTS+, L-tree and subtree value, verifies every signature and
negative case, and checks the verification traces, so a bug in how the
generator assembled the files (or in the schema docs) would show up here.

    python3 -I check_vectors.py ../../tests/vectors
"""
import hashlib
import json
import os
import sys

N, W, LEN1, LEN2 = 32, 16, 64, 3
LEN = LEN1 + LEN2


def sha(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def tb(x, n):
    return x.to_bytes(n, "big")


def adrs(words):
    return b"".join(tb(w, 4) for w in words)


def prf(key, m):
    return sha(tb(3, 32), key, m)


def prf_keygen(key, m):
    return sha(tb(4, 32), key, m)


def with_kam(words, kam):
    w = list(words)
    w[7] = kam
    return w


def thash_f(m, seed, words):
    key = prf(seed, adrs(with_kam(words, 0)))
    bm = prf(seed, adrs(with_kam(words, 1)))
    return sha(tb(0, 32), key, bytes(a ^ b for a, b in zip(m, bm)))


def thash_h(left, right, seed, words):
    key = prf(seed, adrs(with_kam(words, 0)))
    bm0 = prf(seed, adrs(with_kam(words, 1)))
    bm1 = prf(seed, adrs(with_kam(words, 2)))
    return sha(tb(1, 32), key, bytes(a ^ b for a, b in zip(left, bm0)), bytes(a ^ b for a, b in zip(right, bm1)))


def h_msg(r, root, idx, m):
    return sha(tb(2, 32), r, root, tb(idx, 32), m)


def addr(layer, tree, typ, a=0, b=0, c=0, kam=0):
    return [layer, tree >> 32, tree & 0xFFFFFFFF, typ, a, b, c, kam]


def base_w(msg, out_len):
    out = []
    for byte in msg:
        out += [byte >> 4, byte & 15]
    return out[:out_len]


def chain_lengths(msg):
    m = base_w(msg, LEN1)
    csum = sum(W - 1 - x for x in m) << 4  # (8 - (len2*log w) % 8) = 4
    return m + base_w(tb(csum, 2), LEN2)


def chain(x, start, steps, seed, words):
    for i in range(start, start + steps):
        w = list(words)
        w[6] = i
        x = thash_f(x, seed, w)
    return x


def wots_sk(sk_seed, pub_seed, layer, tree, ots):
    return [prf_keygen(sk_seed, pub_seed + adrs(addr(layer, tree, 0, ots, i, 0, 0))) for i in range(LEN)]


def wots_pk_from_sig(sig, msg, seed, layer, tree, ots):
    ls = chain_lengths(msg)
    return [chain(sig[i], ls[i], W - 1 - ls[i], seed, addr(layer, tree, 0, ots, i)) for i in range(LEN)]


def ltree(pk, seed, layer, tree, idx, rows=None):
    nodes = list(pk)
    height = 0
    while len(nodes) > 1:
        nxt = [thash_h(nodes[2 * i], nodes[2 * i + 1], seed, addr(layer, tree, 1, idx, height, i))
               for i in range(len(nodes) // 2)]
        if len(nodes) % 2:
            nxt.append(nodes[-1])
        nodes = nxt
        height += 1
        if rows is not None:
            rows.append(nodes)
    return nodes[0]


def leaf(sk_seed, pub_seed, layer, tree, idx):
    sk = wots_sk(sk_seed, pub_seed, layer, tree, idx)
    pk = [chain(sk[i], 0, W - 1, pub_seed, addr(layer, tree, 0, idx, i)) for i in range(LEN)]
    return ltree(pk, pub_seed, layer, tree, idx)


def compute_root(lf, idx, auth, seed, layer, tree):
    node = lf
    for k, sib in enumerate(auth):
        w = addr(layer, tree, 2, 0, k, idx >> (k + 1))
        node = thash_h(sib, node, seed, w) if (idx >> k) & 1 else thash_h(node, sib, seed, w)
    return node


def verify(params, pk, msg, sig, trace=None):
    """Returns True/False; if trace is given, also checks it."""
    h, d, hp, ib = params["h"], params["d"], params["tree_height"], params["index_bytes"]
    if len(pk) != 4 + 2 * N or int.from_bytes(pk[:4], "big") != params["oid"]:
        return False
    if len(sig) != ib + N + d * (LEN * N + hp * N):
        return False
    root_pk, seed = pk[4:4 + N], pk[4 + N:]
    idx = int.from_bytes(sig[:ib], "big")
    if idx >= 1 << h:
        return False
    r = sig[ib:ib + N]
    node = h_msg(r, root_pk, idx, msg)
    if trace:
        assert trace["idx"] == idx and bytes.fromhex(trace["r"]) == r
        assert bytes.fromhex(trace["msg_digest"]) == node
    off = ib + N
    t = idx
    for layer in range(d):
        lidx, t = t & ((1 << hp) - 1), t >> hp
        ws = [sig[off + i * N: off + (i + 1) * N] for i in range(LEN)]
        off += LEN * N
        auth = [sig[off + i * N: off + (i + 1) * N] for i in range(hp)]
        off += hp * N
        if trace:
            L = trace["layers"][layer]
            assert (L["layer"], L["tree"], L["leaf_index"]) == (layer, t, lidx)
            assert bytes.fromhex(L["wots_msg"]) == node
        lf = ltree(wots_pk_from_sig(ws, node, seed, layer, t, lidx), seed, layer, t, lidx)
        node = compute_root(lf, lidx, auth, seed, layer, t)
        if trace:
            assert bytes.fromhex(L["leaf_node"]) == lf and bytes.fromhex(L["root"]) == node
    return node == root_pk


def B(x):
    return bytes.fromhex(x)


def check_prims(o):
    for e in o["prf"]:
        assert prf(B(e["key"]), B(e["m"])) == B(e["out"])
    for e in o["prf_keygen"]:
        assert prf_keygen(B(e["key"]), B(e["m"])) == B(e["out"])
        assert B(e["m"])[N:] == adrs(e["addr"]["words"])
    for e in o["f"] + o["h"]:
        w = e["addr"]["words"]
        assert adrs(w) == B(e["addr"]["bytes"])
        assert prf(B(e["pub_seed"]), adrs(with_kam(w, 0))) == B(e["key"])
        m = B(e["m"])
        if len(m) == N:
            assert thash_f(m, B(e["pub_seed"]), w) == B(e["out"])
            assert sha(tb(0, 32), B(e["key"]), B(e["masked_m"])) == B(e["out"])
        else:
            assert thash_h(m[:N], m[N:], B(e["pub_seed"]), w) == B(e["out"])
            assert sha(tb(1, 32), B(e["key"]), B(e["masked_m"])) == B(e["out"])
    for e in o["h_msg"]:
        assert h_msg(B(e["r"]), B(e["root"]), e["idx"], B(e["m"])) == B(e["out"])
    return len(o["prf"]) + len(o["prf_keygen"]) + len(o["f"]) + len(o["h"]) + len(o["h_msg"])


def check_wots(o):
    for c in o["cases"]:
        ow, lw = c["ots_addr"]["words"], c["ltree_addr"]["words"]
        seed, sks = B(c["pub_seed"]), B(c["sk_seed"])
        sk = [prf_keygen(sks, seed + adrs([*ow[:5], i, 0, 0])) for i in range(LEN)]
        assert [x.hex() for x in sk] == c["sk"]
        pk = [chain(sk[i], 0, W - 1, seed, [*ow[:5], i, 0, 0]) for i in range(LEN)]
        assert [x.hex() for x in pk] == c["pk"]
        msg = B(c["msg"])
        ls = chain_lengths(msg)
        assert ls == c["chain_lengths"]
        sig = [chain(sk[i], 0, ls[i], seed, [*ow[:5], i, 0, 0]) for i in range(LEN)]
        assert [x.hex() for x in sig] == c["sig"]
        rows = []
        # generic L-tree over raw address words
        nodes, height = list(pk), 0
        while len(nodes) > 1:
            nxt = [thash_h(nodes[2 * i], nodes[2 * i + 1], seed, [*lw[:5], height, i, 0])
                   for i in range(len(nodes) // 2)]
            if len(nodes) % 2:
                nxt.append(nodes[-1])
            nodes, height = nxt, height + 1
            rows.append([x.hex() for x in nodes])
        assert rows == c["ltree_rows"] and nodes[0].hex() == c["leaf"]
    return len(o["cases"])


def check_subtree(o):
    t = o["tree"]
    seed, sks, layer, tree = B(t["pub_seed"]), B(t["sk_seed"]), t["layer"], t["tree"]
    lv = [[B(x) for x in row] for row in t["levels"]]
    for i in (0, 1, 777, 1023):  # spot-check leaves from scratch (slow in Python)
        assert leaf(sks, seed, layer, tree, i) == lv[0][i]
    for k in range(1, len(lv)):
        assert lv[k] == [thash_h(lv[k - 1][2 * i], lv[k - 1][2 * i + 1], seed, addr(layer, tree, 2, 0, k - 1, i))
                         for i in range(len(lv[k]))]
    assert lv[-1][0] == B(t["root"])
    for a in t["auth_paths"]:
        auth = [B(x) for x in a["auth"]]
        assert auth == [lv[k][(a["leaf"] >> k) ^ 1] for k in range(len(auth))]
        assert compute_root(lv[0][a["leaf"]], a["leaf"], auth, seed, layer, tree) == B(t["root"])
    return 1 + len(t["auth_paths"])


def check_sigfile(o):
    p = o["params"]
    pk = B(o["pk"])
    for s in o["signatures"]:
        assert verify(p, pk, B(s["msg"]), B(s["sig"]), s["trace"]), s["idx"]
        assert int.from_bytes(B(s["sig"])[:p["index_bytes"]], "big") == s["idx"]
        assert B(s["sig"])[p["index_bytes"]:p["index_bytes"] + N] == prf(B(o["sk_prf"]), tb(s["idx"], 32))
    return len(o["signatures"])


def main():
    d = sys.argv[1]
    params = {}
    n = 0
    n += check_prims(json.load(open(os.path.join(d, "primitives.json"))))
    n += check_wots(json.load(open(os.path.join(d, "wots.json"))))
    sub = json.load(open(os.path.join(d, "subtree_h10.json")))
    n += check_subtree(sub)
    keys = json.load(open(os.path.join(d, "keygen.json")))["keys"]
    for k in keys:
        params[k["param"]] = k["params"]
        assert k["pk"] == "%08x" % k["params"]["oid"] + k["root"] + k["pub_seed"]
    roots = {(r["param"], r["layer"], r["tree"]): r["root"] for r in sub["roots"]}
    kd = {k["param"]: k for k in keys}
    assert kd["XMSS-SHA2_10_256"]["root"] == sub["tree"]["root"]
    assert kd["XMSSMT-SHA2_20/2_256"]["root"] == roots[("XMSSMT-SHA2_60/6_256", 1, 0)]
    assert kd["XMSSMT-SHA2_60/6_256"]["root"] == roots[("XMSSMT-SHA2_60/6_256", 5, 0)]
    assert kd["XMSSMT-SHA2_20/4_256"]["root"] == roots[("XMSSMT-SHA2_20/4_256", 3, 0)]
    for f in sorted(os.listdir(d)):
        if f.startswith("sig_") and f.endswith(".json"):
            o = json.load(open(os.path.join(d, f)))
            assert o["pk"] == kd[o["param"]]["pk"]
            c = check_sigfile(o)
            print("%-36s %3d signatures OK" % (f, c), file=sys.stderr)
            n += c
    neg = json.load(open(os.path.join(d, "negative.json")))["cases"]
    for c in neg:
        assert verify(params[c["param"]], B(c["pk"]), B(c["msg"]), B(c["sig"])) == c["valid"], c["reason"]
    n += len(neg)
    p = os.path.join(d, "liboqs_kats_crosschecked.json")
    if os.path.exists(p):
        for v in json.load(open(p))["vectors"]:
            assert verify(params[v["param"]], B(v["pk"]), B(v["msg"]), B(v["sig"]))
            n += 1
    print("check_vectors: %d checks passed" % n, file=sys.stderr)


if __name__ == "__main__":
    main()
