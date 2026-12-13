# Design, appendix: analysis scripts

This is part of the XMSS^MT design; [DESIGN.md](DESIGN.md) is the index. These are the
throwaway Python scripts behind the numbers in [design-traversal.md](design-traversal.md) §3.1
and [design-params.md](design-params.md) §6. They are kept here so the results can be
reproduced, because the scratch directory they ran in is not durable. They are research
scripts, not part of the crate, and are reproduced as run (including a dead line in
`bds_sim.sign`).

To reproduce, put the files in one directory `$S`, create an output directory `$O`, and run:

```
# BDS control-flow simulation, one JSON per (h, d, k); ~2 GB RAM and minutes per config
for c in "20 2 0 1048576" "20 2 4 1048576" "20 2 8 1048576" "20 4 0 1048576" "20 4 1 1048576" \
         "20 4 3 1048576" "40 2 0 2200000" "40 2 8 2200000" "40 4 0 2200000" "40 4 4 2200000" \
         "40 8 0 1100000" "40 8 1 1100000" "60 3 0 2200000" "60 3 6 2200000" "60 6 0 2200000" \
         "60 6 2 2200000" "60 6 4 2200000" "60 12 0 1100000" "60 12 1 1100000" "60 12 3 1100000"; do
  set -- $c; python3 -I $S/bds_driver.py $S $1 $2 $3 $4 > $O/bds_$1_$2_$3.json
done
python3 -I $S/bds_checktest.py $S          # self-test: corrupting a node must give bad sigs
python3 -I $S/bds_fixcheck.py $S           # same simulation with the NEXT_i guard fixed
python3 -I $S/wots_stats.py                # E[Σd], E[Σ(d mod s)], lane utilization (Monte Carlo)
python3 -I $S/costmodel.py $O              # writes $O/cost.json
python3 -I $S/wallclock.py $O/cost.json $O/wall.json
```

The placeholders (c16, c_ni, f, η) are constants at the top of `wallclock.py`. Re-run it with
the measured values from `docs/BATCH_HASH.md` to refresh the wall-clock tables.

## `bds_sim.py`

```python
"""
Control-flow port of xmss-reference xmss_core_fast.c (XMSS^MT BDS) with
symbolic node values, to (1) verify auth paths and (2) count work per signature.
Node value = ('N', layer, tree, height, index) or ('BAD',...)
Counts per signature: leaves (WOTS keygen+L-tree), H (tree-node hashes),
rollover WOTS signs (sign root of a new tree), plus 1 message WOTS sign (always).
"""
import sys, collections

class Ctr:
    def __init__(self): self.leaf = 0; self.H = 0; self.wsign = 0
    def reset(self): self.leaf = self.H = self.wsign = 0

C = Ctr()

def leafval(layer, tree, idx):
    C.leaf += 1
    return ('N', layer, tree, 0, idx)

def hnode(left, right, layer, tree, height, index):
    # height = height of children (as in set_tree_height), index = parent index
    C.H += 1
    if left == ('N', layer, tree, height, 2*index) and right == ('N', layer, tree, height, 2*index+1):
        return ('N', layer, tree, height+1, index)
    return ('BAD', layer, tree, height+1, index, left, right)

class TH:
    __slots__ = ('h','next_idx','stackusage','completed','node')
    def __init__(self): self.h=0; self.next_idx=0; self.stackusage=0; self.completed=0; self.node=None

class State:
    def __init__(s, P):
        H, K = P['hp'], P['k']
        s.stack = [None]*(H+1); s.stackoffset = 0; s.stacklevels = [0]*(H+1)
        s.auth = [None]*H; s.keep = [None]*(H//2 if H//2>0 else 1)
        s.treehash = [TH() for _ in range(H-K)]
        s.retain = [None]*max(1, (1<<K)-K-1); s.next_leaf = 0
        s.layer = None; s.tree = None
    def deepcopy_from(s, o):
        s.stack = list(o.stack); s.stackoffset = o.stackoffset; s.stacklevels = list(o.stacklevels)
        s.auth = list(o.auth); s.keep = list(o.keep)
        s.treehash = []
        for t in o.treehash:
            n = TH(); n.h=t.h; n.next_idx=t.next_idx; n.stackusage=t.stackusage; n.completed=t.completed; n.node=t.node
            s.treehash.append(n)
        s.retain = list(o.retain); s.next_leaf = o.next_leaf; s.layer=o.layer; s.tree=o.tree

def retain_off(P, nodeh, i):
    H, K = P['hp'], P['k']
    return (1 << (H - 1 - nodeh)) + nodeh - H + (((i >> nodeh) - 3) >> 1)

def treehash_init(P, st, layer, tree):
    H, K = P['hp'], P['k']
    stack = [None]*(H+2); levels = [0]*(H+2); so = 0
    for t in st.treehash: pass
    for i in range(H-K):
        st.treehash[i].h = i; st.treehash[i].completed = 1; st.treehash[i].stackusage = 0
    for idx in range(1 << H):
        i = idx
        stack[so] = leafval(layer, tree, idx); levels[so] = 0; so += 1
        if H - K > 0 and i == 3:
            st.treehash[0].node = stack[so]   # faithful: reads slot above top
        while so > 1 and levels[so-1] == levels[so-2]:
            nodeh = levels[so-1]
            if i >> nodeh == 1:
                st.auth[nodeh] = stack[so-1]
            else:
                if nodeh < H - K and i >> nodeh == 3:
                    st.treehash[nodeh].node = stack[so-1]
                elif nodeh >= H - K:
                    st.retain[retain_off(P, nodeh, i)] = stack[so-1]
            stack[so-2] = hnode(stack[so-2], stack[so-1], layer, tree, levels[so-1], idx >> (levels[so-1]+1))
            levels[so-2] += 1; so -= 1
    return stack[0]

def minheight_on_stack(P, st, th):
    r = P['hp']
    for i in range(th.stackusage):
        if st.stacklevels[st.stackoffset - i - 1] < r: r = st.stacklevels[st.stackoffset - i - 1]
    return r

def treehash_update(P, th, st, layer, tree):
    nb = leafval(layer, tree, th.next_idx); nodeheight = 0
    while th.stackusage > 0 and st.stacklevels[st.stackoffset-1] == nodeheight:
        left = st.stack[st.stackoffset-1]
        nb = hnode(left, nb, layer, tree, nodeheight, th.next_idx >> (nodeheight+1))
        nodeheight += 1; th.stackusage -= 1; st.stackoffset -= 1
    if nodeheight == th.h:
        th.node = nb; th.completed = 1
    else:
        st.stack[st.stackoffset] = nb; th.stackusage += 1
        st.stacklevels[st.stackoffset] = nodeheight; st.stackoffset += 1; th.next_idx += 1

def bds_treehash_update(P, st, updates, layer, tree):
    H, K = P['hp'], P['k']
    used = 0
    for j in range(updates):
        l_min = H; level = H - K
        for i in range(H - K):
            t = st.treehash[i]
            if t.completed: low = H
            elif t.stackusage == 0: low = i
            else: low = minheight_on_stack(P, st, t)
            if low < l_min: level = i; l_min = low
        if level == H - K: break
        treehash_update(P, st.treehash[level], st, layer, tree); used += 1
    return updates - used

def bds_state_update(P, st, layer, tree):
    H, K = P['hp'], P['k']
    idx = st.next_leaf
    if idx == 1 << H: return -1
    st.stack[st.stackoffset] = leafval(layer, tree, idx)
    st.stacklevels[st.stackoffset] = 0; st.stackoffset += 1
    if H - K > 0 and idx == 3:
        st.treehash[0].node = st.stack[st.stackoffset] if st.stackoffset < len(st.stack) else None
    while st.stackoffset > 1 and st.stacklevels[st.stackoffset-1] == st.stacklevels[st.stackoffset-2]:
        nodeh = st.stacklevels[st.stackoffset-1]
        if idx >> nodeh == 1:
            st.auth[nodeh] = st.stack[st.stackoffset-1]
        else:
            if nodeh < H - K and idx >> nodeh == 3:
                st.treehash[nodeh].node = st.stack[st.stackoffset-1]
            elif nodeh >= H - K:
                st.retain[retain_off(P, nodeh, idx)] = st.stack[st.stackoffset-1]
        lv = st.stacklevels[st.stackoffset-1]
        st.stack[st.stackoffset-2] = hnode(st.stack[st.stackoffset-2], st.stack[st.stackoffset-1], layer, tree, lv, idx >> (lv+1))
        st.stacklevels[st.stackoffset-2] += 1; st.stackoffset -= 1
    st.next_leaf += 1
    return 0

def bds_round(P, st, leaf_idx, layer, tree):
    H, K = P['hp'], P['k']
    tau = H
    for i in range(H):
        if not ((leaf_idx >> i) & 1): tau = i; break
    if tau > 0:
        b0 = st.auth[tau-1]; b1 = st.keep[(tau-1) >> 1]
    if not ((leaf_idx >> (tau+1)) & 1) and tau < H - 1:
        st.keep[tau >> 1] = st.auth[tau]
    if tau == 0:
        st.auth[0] = leafval(layer, tree, leaf_idx)
    else:
        st.auth[tau] = hnode(b0, b1, layer, tree, tau-1, leaf_idx >> tau)
        for i in range(tau):
            if i < H - K: st.auth[i] = st.treehash[i].node
            else:
                offset = (1 << (H - 1 - i)) + i - H
                rowidx = ((leaf_idx >> i) - 1) >> 1
                st.auth[i] = st.retain[offset + rowidx]
        for i in range(min(tau, H - K)):
            startidx = leaf_idx + 1 + 3 * (1 << i)
            if startidx < (1 << H):
                t = st.treehash[i]; t.h = i; t.next_idx = startidx; t.completed = 0; t.stackusage = 0

def keypair(P):
    H, d = P['hp'], P['d']
    states = [State(P) for _ in range(2*d-1)]
    wots_sigs = [None]*(d-1)
    for i in range(2*d-1): states[i].stackoffset = 0; states[i].next_leaf = 0
    for i in range(d-1):
        root = treehash_init(P, states[i], i, 0)
        wots_sigs[i] = ('SIG', i+1, 0, 0, root)   # layer i+1, tree 0, leaf 0 signs root
    root = treehash_init(P, states[d-1], d-1, 0)
    return states, wots_sigs, root

def sign(P, states, wots_sigs, idx, check=True):
    H, d, h = P['hp'], P['d'], P['h']
    mask = (1 << H) - 1
    bad = []
    # assemble signature: check auth paths and cached sigs
    if check:
        it = idx
        for i in range(d):
            leaf = it & mask; tree = it >> H
            for j in range(H):
                exp = ('N', i, tree, j, (leaf >> j) ^ 1)
                if states[i].auth[j] != exp: bad.append(('auth', i, j, states[i].auth[j], exp))
            if i > 0:
                sg = wots_sigs[i-1]
                exp = ('SIG', i, tree, leaf, ('N', i-1, (it_prev >> H), H, 0) if False else None)
                if sg[1] != i or sg[2] != tree or sg[3] != leaf or sg[4] != ('N', i-1, lower_tree, H, 0):
                    bad.append(('sig', i, sg, (i, tree, leaf, lower_tree)))
            lower_tree = tree; it_prev = it
            it >>= H
    C.wsign += 0  # message WOTS sign counted separately
    updates = (H - P['k']) >> 1
    idx_tree = idx >> H; idx_leaf = idx & mask
    needswap_upto = -1
    if (1 + idx_tree) * (1 << H) + idx_leaf < (1 << h):
        bds_state_update(P, states[d], 0, idx_tree + 1)
    for i in range(d):
        if not (((idx + 1) & ((1 << ((i+1)*H)) - 1)) == 0):
            idx_leaf = (idx >> (H * i)) & mask
            idx_tree = idx >> (H * (i+1))
            if i == needswap_upto + 1:
                bds_round(P, states[i], idx_leaf, i, idx_tree)
            updates = bds_treehash_update(P, states[i], updates, i, idx_tree)
            if (1 + idx_tree) * (1 << H) + idx_leaf < (1 << (h - H * i)):
                if i > 0 and updates > 0 and states[d+i].next_leaf < (1 << h):
                    bds_state_update(P, states[d+i], i, idx_tree + 1)
                    updates -= 1
        elif idx < (1 << h) - 1:
            # swap NEXT_i into current
            tmp = State(P); tmp.deepcopy_from(states[i]); states[i].deepcopy_from(states[d+i]); states[d+i].deepcopy_from(tmp)
            new_tree = (idx + 1) >> ((i+1) * H)
            new_leaf_up = ((idx >> ((i+1)*H)) + 1) & mask
            up_tree = (idx + 1) >> ((i+2) * H)
            root = states[i].stack[0]
            C.wsign += 1
            wots_sigs[i] = ('SIG', i+1, up_tree, new_leaf_up, root)
            states[d+i].stackoffset = 0; states[d+i].next_leaf = 0
            updates = (updates - 1) % (1 << 32)  # unsigned wrap, faithful
            needswap_upto = i
            for j in range(H - P['k']): states[i].treehash[j].completed = 1
    return bad

def run(hfull, d, k, nsigs, check=True, start=0):
    H = hfull // d
    P = {'h': hfull, 'd': d, 'hp': H, 'k': k}
    C.reset()
    states, wots, root = keypair(P)
    kg = (C.leaf, C.H)
    stats = []
    nbad = 0; firstbad = None
    for idx in range(nsigs):
        C.reset()
        bad = sign(P, states, wots, idx, check)
        if bad:
            nbad += 1
            if firstbad is None: firstbad = (idx, bad[:2])
        stats.append((C.leaf, C.H, C.wsign))
    return kg, stats, nbad, firstbad

if __name__ == '__main__':
    hfull, d, k, n = map(int, sys.argv[1:5])
    kg, stats, nbad, firstbad = run(hfull, d, k, n)
    print('keygen leaves,H', kg, 'bad sigs', nbad, firstbad)
    L = [s[0] for s in stats]; Hh = [s[1] for s in stats]; W = [s[2] for s in stats]
    print('avg leaf %.4f max %d; avg H %.3f max %d; rollover wsigns total %d max %d' % (sum(L)/len(L), max(L), sum(Hh)/len(Hh), max(Hh), sum(W), max(W)))
    print('leaf histogram', sorted(collections.Counter(L).items()))
```

## `bds_driver.py`

```python
import sys, json, collections
sys.path.insert(0, sys.argv[1])
import bds_sim as B
hfull, d, k, n = map(int, sys.argv[2:6])
kg, stats, nbad, firstbad = B.run(hfull, d, k, n, check=True)
L = [s[0] for s in stats]; Hh = [s[1] for s in stats]; W = [s[2] for s in stats]
# worst combined (leaf, H, W) by leaf-equivalent work
LEAF, HC = 4550, 6
work = [s[0]*LEAF + s[1]*HC + s[2]*2144 for s in stats]
wi = max(range(len(work)), key=lambda i: work[i])
out = dict(h=hfull, d=d, k=k, n=n, keygen_leaves=kg[0], keygen_H=kg[1], bad=nbad, firstbad=str(firstbad)[:300],
           avg_leaf=sum(L)/n, max_leaf=max(L), avg_H=sum(Hh)/n, max_H=max(Hh), tot_wsign=sum(W), max_wsign=max(W),
           worst_idx=wi, worst=stats[wi], leaf_hist=sorted(collections.Counter(L).items()))
print(json.dumps(out))
```

## `bds_checktest.py`

```python
import sys; sys.path.insert(0, sys.argv[1])
import bds_sim as B
P = {'h': 20, 'd': 2, 'hp': 10, 'k': 0}
states, wots, root = B.keypair(P)
nb = 0
for idx in range(3000):
    if idx == 1500: states[0].treehash[3].node = ('X',)   # corrupt
    bad = B.sign(P, states, wots, idx)
    if bad: nb += 1
print('bad after corruption:', nb)
```

## `bds_fixcheck.py`

```python
import sys; sys.path.insert(0, sys.argv[1])
import bds_sim as B
# Variant: the NEXT_i update guard compares next_leaf against 2^tree_height (instead of 2^full_height)
src = open(sys.argv[1] + '/bds_sim.py').read()
src = src.replace("states[d+i].next_leaf < (1 << h)", "states[d+i].next_leaf < (1 << H)")
ns = {}
exec(compile(src, 'bds_sim_fixed', 'exec'), ns)
for (h, d, k, n) in [(40, 8, 0, 1100000), (60, 12, 0, 1100000), (20, 4, 3, 1048576)]:
    kg, stats, nbad, firstbad = ns['run'](h, d, k, n)
    L = [s[0] for s in stats]
    print(h, d, k, 'bad', nbad, 'first', str(firstbad)[:120], 'avgL %.3f maxL %d' % (sum(L)/len(L), max(L)))
```

## `wots_stats.py`

```python
import os, statistics, itertools
def digits(msg):
    m = []
    for b in msg: m += [b >> 4, b & 15]
    csum = sum(15 - x for x in m)
    csum <<= 4
    cb = csum.to_bytes(2, 'big')
    c = [cb[0] >> 4, cb[0] & 15, cb[1] >> 4]
    return m + c
N = 200000
S = []; mods = {s: [] for s in (2, 4, 8)}; lock = []; lock8 = []; ver = []
mx = 0; mn = 10**9
import random
rnd = random.Random(1)
for _ in range(N):
    msg = bytes(rnd.getrandbits(8) for _ in range(32))
    b = digits(msg)
    s = sum(b); S.append(s); mx = max(mx, s); mn = min(mn, s)
    for st in mods: mods[st].append(sum(x % st for x in b))
    # lockstep: sort chains by length desc, batches of 16 -> cost = sum over batches of max len * 16
    bs = sorted(b, reverse=True)
    lock.append(sum(max(bs[i:i+16]) * 16 for i in range(0, 67, 16)))
    # unsorted lockstep (chains in natural order)
    lock8.append(sum(max(b[i:i+16]) * 16 for i in range(0, 67, 16)))
    ver.append(sum(15 - x for x in b))
print('E[sum b] = %.2f  sd %.2f  min %d max %d (sample)' % (statistics.mean(S), statistics.pstdev(S), mn, mx))
print('E[sum (15-b)] verify steps = %.2f' % statistics.mean(ver))
for st in mods: print('E[sum b mod %d] = %.2f, p99.9 %d, max %d' % (st, statistics.mean(mods[st]), sorted(mods[st])[int(N*0.999)], max(mods[st])))
print('lane-slots used by sorted lockstep x16: E=%.1f (util %.3f)' % (statistics.mean(lock), statistics.mean(S)/statistics.mean(lock)))
print('lane-slots used by unsorted lockstep x16: E=%.1f (util %.3f)' % (statistics.mean(lock8), statistics.mean(S)/statistics.mean(lock8)))
# exact worst case over all message sums
best = max(Sm + sum(int(c) for c in [((960-Sm)<<4)>>12 & 15, ((960-Sm)<<4)>>8 & 15, ((960-Sm)<<4)>>4 & 15]) for Sm in range(0, 961))
worst_low = min(Sm + sum(int(c) for c in [((960-Sm)<<4)>>12 & 15, ((960-Sm)<<4)>>8 & 15, ((960-Sm)<<4)>>4 & 15]) for Sm in range(0, 961))
print('exact max sum b over all messages =', best, ' min =', worst_low)
print('p99.9 sum b', sorted(S)[int(N*0.999)], 'p50', sorted(S)[N//2])
```

## `costmodel.py`

```python
import math, json, glob, os, sys
n, LEN, W = 32, 67, 16
# --- per-function compression counts (SHA-256, n=32, with midstates for PUB_SEED/SK_SEED/SK_PRF) ---
PRF = 1; PRF_KG = 2; F = 4; Hc = 6
def HMSG(mlen): return 2 + math.ceil((mlen + 9) / 64)
R = 1
EB = 498.98      # E[sum b_i] (MC, 200k samples)
EV = 506.02      # E[sum (15-b_i)]
BMAX = 960
MOD = {1: 0.0, 2: 33.80, 4: 100.20, 8: 232.64}
MODMAX = {1: 0, 2: 52, 4: 144, 8: 320}   # sample max; exact worst bounded by 67*(s-1)
LEAF = LEN * PRF_KG + LEN * (W - 1) * F + (LEN - 1) * Hc
WSIGN_AVG = LEN * PRF_KG + F * EB
WSIGN_MAX = LEN * PRF_KG + F * BMAX
def tree(hp): return (1 << hp) * LEAF + ((1 << hp) - 1) * Hc
SETS = [(20,2),(20,4),(40,2),(40,4),(40,8),(60,3),(60,6),(60,12)]
OID = {(20,2):1,(20,4):2,(40,2):3,(40,4):4,(40,8):5,(60,3):6,(60,6):7,(60,12):8}
def sizes(h, d):
    hp = h // d; ib = (h + 7) // 8
    sig = ib + n + d * (LEN + hp) * n
    return dict(idx_bytes=ib, sig=sig, pk=4 + 2*n, sk_min=4 + ib + 4*n)
def ref_sk_bytes(h, d, k):
    hp = h // d; ib = (h + 7) // 8
    return 4 + ib + 4*n + (2*d - 1) * ((hp+1)*n + 4 + hp + 1 + hp*n + (hp>>1)*n + (hp-k)*(7+n) + ((1<<k)-k-1)*n + 4) + (d-1)*LEN*n
def mem_full(h, d):
    hp = h // d; t = ((1 << (hp+1)) - 1) * n
    return d * t + (d - 1) * t + 2 * (d - 1) * LEN * n
def mem_chain(h, d, s):
    hp = h // d
    return (1 << hp) * LEN * math.ceil(16 / s) * n
def upper_amort(h, d):
    hp = h // d
    return sum(tree(hp) / 2**(hp*(i+1)) + WSIGN_AVG / 2**(hp*i) for i in range(1, d))
def verify(h, d, mlen=32, worst=False):
    hp = h // d
    steps = (15*LEN - 15) if worst else EV
    return HMSG(mlen) + d * (F * steps + (LEN-1)*Hc + hp*Hc)
# BDS sim results
bds = {}
for f in glob.glob(os.path.join(sys.argv[1], 'bds_*.json')):
    o = json.load(open(f)); bds[(o['h'], o['d'], o['k'])] = o
out = {}
print('LEAF', LEAF, 'WSIGN avg', WSIGN_AVG, 'max', WSIGN_MAX)
for (h, d) in SETS:
    hp = h // d
    s = sizes(h, d)
    base = R + HMSG(32)
    T = tree(hp)
    row = dict(name=f'{h}/{d}', hp=hp, **s, tree=T, keygen_pk=T, keygen_full=d*T, verify_avg=verify(h,d), verify_max=verify(h,d,worst=True))
    # (b) full subtree caching
    row['b_avg'] = base + WSIGN_AVG + LEAF + Hc + upper_amort(h, d)
    row['b_crit_avg'] = base + WSIGN_AVG
    row['b_crit_max'] = base + WSIGN_MAX
    row['b_bg'] = LEAF + Hc + upper_amort(h, d)
    row['b_mem'] = mem_full(h, d)
    for st in (1, 2, 4, 8):
        row[f'c{st}_crit_avg'] = base + F * MOD[st]
        row[f'c{st}_crit_max'] = base + F * 67 * (st - 1)
        row[f'c{st}_total'] = base + F * MOD[st] + LEAF + Hc + upper_amort(h, d)
        row[f'c{st}_mem'] = mem_full(h, d) + mem_chain(h, d, st)
    # (a) BDS per k
    row['bds'] = {}
    for (hh, dd, k), o in sorted(bds.items()):
        if (hh, dd) != (h, d): continue
        avgc = base + WSIGN_AVG + o['avg_leaf']*LEAF + o['avg_H']*Hc + (o['tot_wsign']/o['n'])*WSIGN_AVG
        L, HH, Wr = o['worst']
        maxc = base + WSIGN_MAX + o['max_leaf']*LEAF + o['max_H']*Hc + max(o['max_wsign'], d-1)*WSIGN_MAX
        row['bds'][k] = dict(avg_leaf=o['avg_leaf'], max_leaf=o['max_leaf'], avg=avgc, maxc=maxc, bad=o['bad'], n=o['n'],
                             mem=ref_sk_bytes(h, d, k), max_wsign_obs=o['max_wsign'])
    row['rebuild_avg'] = (d + (d-1)/2) * T
    row['rebuild_max'] = (2*d - 1) * T
    row['first_sig'] = d * T
    out[row['name']] = row
json.dump(out, open(os.path.join(sys.argv[1], 'cost.json'), 'w'), indent=1)
def fmt(x):
    if x >= 1e9: return '%.2fG' % (x/1e9)
    if x >= 1e6: return '%.2fM' % (x/1e6)
    if x >= 1e4: return '%.1fK' % (x/1e3)
    return '%d' % round(x)
def fmb(x):
    if x >= 2**30: return '%.1f GiB' % (x/2**30)
    if x >= 2**20: return '%.1f MiB' % (x/2**20)
    if x >= 2**10: return '%.1f KiB' % (x/2**10)
    return '%d B' % x
for name, r in out.items():
    print(name, 'sig', r['sig'], 'pk', r['pk'], 'tree', fmt(r['tree']), 'kg', fmt(r['keygen_full']), 'verify', fmt(r['verify_avg']), fmt(r['verify_max']),
          'b', fmt(r['b_avg']), 'b_mem', fmb(r['b_mem']), 'c1', fmt(r['c1_total']), fmb(r['c1_mem']), 'c4', fmt(r['c4_total']), fmb(r['c4_mem']))
    for k, b in r['bds'].items():
        print('   bds k=%d avgL %.3f maxL %d avg %s max %s mem %s bad %d/%d' % (k, b['avg_leaf'], b['max_leaf'], fmt(b['avg']), fmt(b['maxc']), fmb(b['mem']), b['bad'], b['n']))
```

## `wallclock.py`

```python
import json, math, sys
cost = json.load(open(sys.argv[1]))
f = 4.5e9; eta = 0.9; P = 16
CPU = {'Zen4': dict(c16=50, cni=130), 'Zen5': dict(c16=25, cni=130)}
EB, EV = 498.98, 506.02
MOD = {1: 0.0, 2: 33.80, 4: 100.20, 8: 232.64}
LEAF, Hc, F = 4550, 6, 4
def x16calls(lane_compressions, util): return math.ceil(lane_compressions / (16 * util))
def us(cyc): return cyc / f * 1e6
def lat_sign_b(c):
    return 4*c['cni'] + (10 + x16calls(F*EB, 0.9)) * 16 * c['c16']
def lat_sign_c(c, s):
    extra = 0 if s == 1 else x16calls(F*MOD[s], 0.8) * 16 * c['c16']
    return 4*c['cni'] + 15000/32 + extra
def lat_verify(c, h, d):
    hp = h // d
    up = math.ceil(d*(66+hp)*4/16) * 16 * c['c16']
    per = x16calls(F*EV, 0.9) * 16 * c['c16'] + 4*c['c16']*16  # chains (+ ~sk-free) ; small slack
    lt = sum(2*min(math.ceil(w/16)*16*c['c16'], w*c['cni']) for w in (33,17,8,4,2,1,1))
    path = 2*hp*c['cni']
    return 3*c['cni'] + up + d*(per + lt + path)
def fmt_t(sec):
    if sec >= 3600: return '%.1f h' % (sec/3600)
    if sec >= 60: return '%.1f min' % (sec/60)
    if sec >= 1: return '%.2f s' % sec
    if sec >= 1e-3: return '%.1f ms' % (sec*1e3)
    return '%.1f us' % (sec*1e6)
def fmt_rate(r):
    if r >= 1e6: return '%.2fM/s' % (r/1e6)
    if r >= 1e3: return '%.1fK/s' % (r/1e3)
    return '%.0f/s' % r
rows = []
for name, r in cost.items():
    h, d = map(int, name.split('/')); hp = h//d
    bk = r['bds']
    def hrb_ok(k): return (hp - int(k)) % 2 == 0 and (hp - int(k))//2 >= d - 1 and bk[k]['bad'] == 0
    okk = [k for k in bk if hrb_ok(k)]
    best_k = min(okk, key=lambda k: bk[k]['avg']) if okk else '0'
    star = '' if okk else '*'
    for cpu, c in CPU.items():
        T1 = lambda C: C * c['c16'] / f
        T16 = lambda C: C * c['c16'] / (P * f * eta)
        rows.append(dict(name=name, cpu=cpu,
            kg1=fmt_t(T1(r['keygen_full'])), kg16=fmt_t(T16(r['keygen_full'])), kgpk16=fmt_t(T16(r['keygen_pk'])),
            thr_bds=fmt_rate(1/T16(bk[best_k]['avg'])) if bk else '-', bdsk=str(best_k)+star,
            thr_b=fmt_rate(1/T16(r['b_avg'])), thr_c1=fmt_rate(1/T16(r['c1_total'])), thr_c4=fmt_rate(1/T16(r['c4_total'])),
            thr1_c1=fmt_rate(1/T1(r['c1_total'])), thr1_b=fmt_rate(1/T1(r['b_avg'])), thr1_bds=fmt_rate(1/T1(bk[best_k]['avg'])) if bk else '-',
            lat_b=fmt_t(lat_sign_b(c)/f), lat_c1=fmt_t(lat_sign_c(c,1)/f), lat_c2=fmt_t(lat_sign_c(c,2)/f), lat_c4=fmt_t(lat_sign_c(c,4)/f),
            lat_bds_avg=fmt_t((lat_sign_b(c) + (bk[best_k]['avg'] - (4 + 2129.92))*c['c16'])/f) if bk else '-',
            lat_bds_max=fmt_t((bk[best_k]['maxc'])*c['c16']/f) if bk else '-',
            ver_lat=fmt_t(lat_verify(c, h, d)/f), ver_thr=fmt_rate(1/T16(r['verify_avg'])),
            rebuild16=fmt_t(T16(r['rebuild_avg'])) + ' / ' + fmt_t(T16(r['rebuild_max'])),
            first16=fmt_t(T16(r['first_sig'])),
            tree_time16=fmt_t(T16(r['tree'])), tree_life=fmt_t(2**hp / (1/T16(r['c1_total']))),
            life_c1=fmt_t(2**h / (1/T16(r['c1_total']))) ))
json.dump(rows, open(sys.argv[2], 'w'), indent=1)
for x in rows: print(x)
```

