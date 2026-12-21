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

/*
 * xmss-ref-harness: dump XMSS / XMSS^MT values computed by the XMSS reference
 * implementation (https://github.com/XMSS/xmss-reference) as JSON.
 *
 * Everything cryptographic is done by the (unmodified) reference code. The
 * reference keeps several helpers `static` (expand_seed, gen_chain, base_w,
 * l_tree, compute_root, treehash), so this file #includes the three reference
 * translation units that define them instead of linking them separately.
 * The only harness-side logic is (a) argument parsing / JSON output and
 * (b) a few loops that *record* intermediate values (tree levels, L-tree rows,
 * per-layer roots during verification); each of those is cross-checked
 * against the corresponding reference routine and the program aborts on any
 * mismatch.
 *
 * Only SHA-2 parameter sets with n = 32 are exercised by the vector generator,
 * but the code is parameter-agnostic.
 *
 * Build: see Makefile (needs the reference checkout and OpenSSL libcrypto).
 */
#define _GNU_SOURCE /* sched_getaffinity, CPU_COUNT */
#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sched.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/sha.h>

/* Reference sources with static helpers (do NOT also link these). */
#include "wots.c"
#include "xmss_commons.c"
#include "xmss_core.c"

#include "hash.h"
#include "hash_address.h"
#include "params.h"
#include "utils.h"
#include "xmss.h"

/* ------------------------------------------------------------------------ */
/* Tiny JSON emitter                                                         */
/* ------------------------------------------------------------------------ */

static int need_comma[64];
static int depth;

static void j_sep(void)
{
    if (need_comma[depth]) {
        putchar(',');
    }
    need_comma[depth] = 1;
}

static void j_key(const char *k)
{
    j_sep();
    if (k) {
        printf("\"%s\":", k);
    }
}

static void j_obj(const char *k) { j_key(k); putchar('{'); need_comma[++depth] = 0; }
static void j_obj_end(void)
{
    depth--;
    putchar('}');
    if (depth == 0) {
        need_comma[0] = 0; /* next top-level document (JSON lines) */
    }
}
static void j_arr(const char *k) { j_key(k); putchar('['); need_comma[++depth] = 0; }
static void j_arr_end(void) { depth--; putchar(']'); }

static void j_hex(const char *k, const unsigned char *b, size_t n)
{
    size_t i;
    j_key(k);
    putchar('"');
    for (i = 0; i < n; i++) {
        printf("%02x", b[i]);
    }
    putchar('"');
}

static void j_u64(const char *k, unsigned long long v) { j_key(k); printf("%llu", v); }
static void j_str(const char *k, const char *s) { j_key(k); printf("\"%s\"", s); }
static void j_bool(const char *k, int v) { j_key(k); printf(v ? "true" : "false"); }

static void j_addr(const char *k, const uint32_t addr[8])
{
    unsigned char b[32];
    int i;
    j_obj(k);
    j_arr("words");
    for (i = 0; i < 8; i++) {
        j_u64(NULL, addr[i]);
    }
    j_arr_end();
    addr_to_bytes(b, addr);
    j_hex("bytes", b, 32);
    j_obj_end();
}

static void j_hex_list(const char *k, const unsigned char *b, size_t count, size_t n)
{
    size_t i;
    j_arr(k);
    for (i = 0; i < count; i++) {
        j_hex(NULL, b + i * n, n);
    }
    j_arr_end();
}

/* ------------------------------------------------------------------------ */
/* Helpers                                                                   */
/* ------------------------------------------------------------------------ */

static void die(const char *msg)
{
    fflush(stdout);
    fprintf(stderr, "xmss-ref-harness: %s\n", msg);
    exit(2);
}

static void check(int cond, const char *what)
{
    if (!cond) {
        fflush(stdout);
        fprintf(stderr, "xmss-ref-harness: CROSS-CHECK FAILED: %s\n", what);
        exit(3);
    }
}

static void *xmalloc(size_t n)
{
    void *p = calloc(1, n ? n : 1);
    if (!p) {
        die("out of memory");
    }
    return p;
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Parses "HEX" or "@path" (raw binary file). Returns malloc'd buffer. */
static unsigned char *parse_bytes(const char *s, size_t *outlen)
{
    unsigned char *buf;
    size_t len, i;

    if (s[0] == '@') {
        FILE *f = fopen(s + 1, "rb");
        long sz;
        if (!f) {
            fprintf(stderr, "cannot open %s: %s\n", s + 1, strerror(errno));
            exit(2);
        }
        fseek(f, 0, SEEK_END);
        sz = ftell(f);
        fseek(f, 0, SEEK_SET);
        buf = xmalloc((size_t)sz);
        if (sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
            die("short read");
        }
        fclose(f);
        *outlen = (size_t)sz;
        return buf;
    }
    len = strlen(s);
    if (len % 2) {
        die("odd-length hex string");
    }
    buf = xmalloc(len / 2);
    for (i = 0; i < len / 2; i++) {
        int hi = hexval(s[2 * i]), lo = hexval(s[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            die("bad hex digit");
        }
        buf[i] = (unsigned char)(hi << 4 | lo);
    }
    *outlen = len / 2;
    return buf;
}

static unsigned long long parse_u64(const char *s)
{
    char *end;
    unsigned long long v;
    errno = 0;
    v = strtoull(s, &end, 0);
    if (errno || *end) {
        die("bad integer");
    }
    return v;
}

/* Parameter set: by name, e.g. "XMSS-SHA2_10_256" or "XMSSMT-SHA2_60/6_256". */
typedef struct {
    xmss_params p;
    uint32_t oid;
    int mt;
    const char *name;
} pset;

static void load_params(pset *ps, const char *name)
{
    ps->name = name;
    if (!strncmp(name, "XMSSMT-", 7)) {
        ps->mt = 1;
        if (xmssmt_str_to_oid(&ps->oid, name) || xmssmt_parse_oid(&ps->p, ps->oid)) {
            die("unknown XMSSMT parameter set");
        }
    }
    else {
        ps->mt = 0;
        if (xmss_str_to_oid(&ps->oid, name) || xmss_parse_oid(&ps->p, ps->oid)) {
            die("unknown XMSS parameter set");
        }
    }
}

static void j_params(const pset *ps)
{
    const xmss_params *p = &ps->p;
    j_obj("params");
    j_str("name", ps->name);
    j_u64("oid", ps->oid);
    j_bool("xmssmt", ps->mt);
    j_u64("n", p->n);
    j_u64("w", p->wots_w);
    j_u64("len", p->wots_len);
    j_u64("h", p->full_height);
    j_u64("d", p->d);
    j_u64("tree_height", p->tree_height);
    j_u64("index_bytes", p->index_bytes);
    j_u64("sig_bytes", p->sig_bytes);
    j_u64("pk_bytes", XMSS_OID_LEN + p->pk_bytes);
    j_obj_end();
}

/* Default deterministic seeds (same layout as reference test/vectors.c):
   SK_SEED = 00..1f, SK_PRF = 20..3f, PUB_SEED = 40..5f for n = 32. */
typedef struct {
    unsigned char *sk_seed, *sk_prf, *pub_seed;
} seeds;

static void load_seeds(seeds *s, const xmss_params *p, const char *hexseed)
{
    unsigned char *buf;
    size_t len, i;
    if (hexseed) {
        buf = parse_bytes(hexseed, &len);
        if (len != 3 * p->n) {
            die("--seed must be 3n bytes: SK_SEED || SK_PRF || PUB_SEED");
        }
    }
    else {
        buf = xmalloc(3 * p->n);
        for (i = 0; i < 3 * p->n; i++) {
            buf[i] = (unsigned char)i;
        }
    }
    s->sk_seed = buf;
    s->sk_prf = buf + p->n;
    s->pub_seed = buf + 2 * p->n;
}

static void j_seeds(const seeds *s, const xmss_params *p)
{
    j_hex("sk_seed", s->sk_seed, p->n);
    j_hex("sk_prf", s->sk_prf, p->n);
    j_hex("pub_seed", s->pub_seed, p->n);
}

/* ------------------------------------------------------------------------ */
/* prims: PRF, PRF_keygen, F, H, H_msg                                       */
/* ------------------------------------------------------------------------ */

static void sample_addresses(uint32_t a[6][8])
{
    int i;
    memset(a, 0, 6 * 8 * sizeof(uint32_t));
    /* 0: all-zero OTS address */
    /* 1: OTS, layer 5, tree 0x00000123456789ab, ots 1023, chain 66, hash 14 */
    set_layer_addr(a[1], 5);
    set_tree_addr(a[1], 0x00000123456789abULL);
    set_type(a[1], XMSS_ADDR_TYPE_OTS);
    set_ots_addr(a[1], 1023);
    set_chain_addr(a[1], 66);
    set_hash_addr(a[1], 14);
    /* 2: L-tree, layer 2, tree 0x0000000fedcba987, ltree 513, height 3, index 4 */
    set_layer_addr(a[2], 2);
    set_tree_addr(a[2], 0x0000000fedcba987ULL);
    set_type(a[2], XMSS_ADDR_TYPE_LTREE);
    set_ltree_addr(a[2], 513);
    set_tree_height(a[2], 3);
    set_tree_index(a[2], 4);
    /* 3: hash tree, layer 11, tree 0x007fffffffffffff, height 4, index 63 */
    set_layer_addr(a[3], 11);
    set_tree_addr(a[3], 0x007fffffffffffffULL);
    set_type(a[3], XMSS_ADDR_TYPE_HASHTREE);
    set_tree_height(a[3], 4);
    set_tree_index(a[3], 63);
    /* 4: hash tree, layer 0, tree 0, height 9, index 0 (root of a h'=10 tree) */
    set_type(a[4], XMSS_ADDR_TYPE_HASHTREE);
    set_tree_height(a[4], 9);
    /* 5: reference test/vectors.c style: word i = 500000000 * i */
    for (i = 0; i < 8; i++) {
        a[5][i] = 500000000u * (uint32_t)i;
    }
}

static void fill_pattern(unsigned char *b, size_t n, unsigned seed)
{
    size_t i;
    for (i = 0; i < n; i++) {
        b[i] = (unsigned char)(seed * 31 + i * 7 + (i >> 3));
    }
}

static int cmd_prims(const char *hexseed)
{
    pset ps;
    seeds s;
    xmss_params *p;
    uint32_t addrs[6][8];
    unsigned char in[64], in2[64], out[64], key[64], bm[128], ab[32];
    unsigned char raw[32 + 3 * 64];
    unsigned char *mbuf;
    unsigned long long idx_samples[] = {0, 1, 1023, 1024, 0x0fffffffffffffffULL};
    size_t msg_lens[] = {0, 1, 32, 33, 55, 56, 63, 64, 119, 120, 1000};
    unsigned i, k;

    load_params(&ps, "XMSSMT-SHA2_60/6_256");
    p = &ps.p;
    load_seeds(&s, p, hexseed);
    sample_addresses(addrs);

    j_obj(NULL);
    j_str("kind", "primitives");
    j_params(&ps);
    j_u64("padding_len", p->padding_len);
    j_seeds(&s, p);

    /* PRF(KEY, M) = SHA256(toByte(3,32) || KEY || M), |M| = 32 */
    j_arr("prf");
    for (i = 0; i < 5; i++) {
        /* PRF(SK_PRF, toByte(idx, 32)) -- signature randomizer R */
        ull_to_bytes(in, 32, idx_samples[i]);
        prf(p, out, in, s.sk_prf);
        j_obj(NULL);
        j_str("note", "R = PRF(SK_PRF, toByte(idx,32))");
        j_u64("idx", idx_samples[i]);
        j_hex("key", s.sk_prf, p->n);
        j_hex("m", in, 32);
        j_hex("out", out, p->n);
        j_obj_end();
    }
    for (i = 0; i < 6; i++) {
        /* PRF(PUB_SEED, ADRS) -- key/bitmask generation */
        addr_to_bytes(ab, addrs[i]);
        prf(p, out, ab, s.pub_seed);
        j_obj(NULL);
        j_str("note", "PRF(PUB_SEED, ADRS)");
        j_addr("addr", addrs[i]);
        j_hex("key", s.pub_seed, p->n);
        j_hex("m", ab, 32);
        j_hex("out", out, p->n);
        j_obj_end();
    }
    j_arr_end();

    /* PRF_keygen(KEY, M) = SHA256(toByte(4,32) || KEY || M), |M| = n + 32.
       WOTS+ sk[i] = PRF_keygen(SK_SEED, PUB_SEED || ADRS), ADRS = OTS address
       with chain = i, hash = 0, keyAndMask = 0 (NIST SP 800-208). */
    j_arr("prf_keygen");
    for (i = 0; i < 3; i++) {
        uint32_t a[8];
        memcpy(a, addrs[i < 2 ? i : 1], sizeof(a));
        if (i == 2) {
            set_chain_addr(a, 0);
        }
        set_hash_addr(a, 0);
        set_key_and_mask(a, 0);
        memcpy(in2, s.pub_seed, p->n);
        addr_to_bytes(in2 + p->n, a);
        prf_keygen(p, out, in2, s.sk_seed);
        j_obj(NULL);
        j_str("note", "WOTS+ sk element: PRF_keygen(SK_SEED, PUB_SEED || ADRS[hash=0,keyAndMask=0])");
        j_addr("addr", a);
        j_hex("key", s.sk_seed, p->n);
        j_hex("m", in2, p->n + 32);
        j_hex("out", out, p->n);
        j_obj_end();
    }
    j_arr_end();

    /* F (tweaked): KEY = PRF(SEED, ADRS[kam=0]), BM = PRF(SEED, ADRS[kam=1]),
       out = SHA256(toByte(0,32) || KEY || (M xor BM)) */
    j_arr("f");
    for (i = 0; i < 6; i++) {
        uint32_t a[8];
        fill_pattern(in, p->n, i);
        memcpy(a, addrs[i], sizeof(a));
        set_key_and_mask(a, 0);
        addr_to_bytes(ab, a);
        prf(p, key, ab, s.pub_seed);
        set_key_and_mask(a, 1);
        addr_to_bytes(ab, a);
        prf(p, bm, ab, s.pub_seed);
        memcpy(a, addrs[i], sizeof(a));
        thash_f(p, out, in, s.pub_seed, a);
        /* harness-side sanity check of the raw F construction */
        memset(raw, 0, 32);
        raw[31] = 0;
        memcpy(raw + 32, key, 32);
        for (k = 0; k < 32; k++) raw[64 + k] = in[k] ^ bm[k];
        SHA256(raw, 96, raw);
        check(!memcmp(raw, out, 32), "F = SHA256(toByte(0,32)||KEY||M^BM)");
        j_obj(NULL);
        j_addr("addr", addrs[i]);
        j_hex("pub_seed", s.pub_seed, p->n);
        j_hex("m", in, p->n);
        j_hex("key", key, p->n);
        j_hex("bitmask", bm, p->n);
        for (k = 0; k < 32; k++) in2[k] = in[k] ^ bm[k];
        j_hex("masked_m", in2, p->n);
        j_hex("out", out, p->n);
        j_obj_end();
    }
    j_arr_end();

    /* H (tweaked): KEY = PRF(SEED, ADRS[kam=0]), BM_0 = PRF(.., kam=1),
       BM_1 = PRF(.., kam=2), out = SHA256(toByte(1,32)||KEY||(L^BM_0)||(R^BM_1)) */
    j_arr("h");
    for (i = 0; i < 6; i++) {
        uint32_t a[8];
        fill_pattern(in, 2 * p->n, 100 + i);
        memcpy(a, addrs[i], sizeof(a));
        set_key_and_mask(a, 0);
        addr_to_bytes(ab, a);
        prf(p, key, ab, s.pub_seed);
        set_key_and_mask(a, 1);
        addr_to_bytes(ab, a);
        prf(p, bm, ab, s.pub_seed);
        set_key_and_mask(a, 2);
        addr_to_bytes(ab, a);
        prf(p, bm + p->n, ab, s.pub_seed);
        memcpy(a, addrs[i], sizeof(a));
        thash_h(p, out, in, s.pub_seed, a);
        memset(raw, 0, 32);
        raw[31] = 1;
        memcpy(raw + 32, key, 32);
        for (k = 0; k < 64; k++) raw[64 + k] = in[k] ^ bm[k];
        SHA256(raw, 128, raw);
        check(!memcmp(raw, out, 32), "H = SHA256(toByte(1,32)||KEY||(M^BM))");
        j_obj(NULL);
        j_addr("addr", addrs[i]);
        j_hex("pub_seed", s.pub_seed, p->n);
        j_hex("m", in, 2 * p->n);
        j_hex("key", key, p->n);
        j_hex("bitmask", bm, 2 * p->n);
        for (k = 0; k < 64; k++) in2[k] = in[k] ^ bm[k];
        j_hex("masked_m", in2, 2 * p->n);
        j_hex("out", out, p->n);
        j_obj_end();
    }
    j_arr_end();

    /* H_msg(KEY, M) = SHA256(toByte(2,32) || KEY || M), KEY = R || root || toByte(idx, n) */
    j_arr("h_msg");
    mbuf = xmalloc(p->padding_len + 3 * p->n + 1000);
    for (i = 0; i < sizeof(msg_lens) / sizeof(msg_lens[0]); i++) {
        unsigned long long idx = (i % 2) ? 0x0fffffffffffffffULL - i : (unsigned long long)i * 1000003ULL;
        unsigned char r[32], root[32];
        size_t mlen = msg_lens[i];
        unsigned char *m = mbuf + p->padding_len + 3 * p->n;
        ull_to_bytes(in, 32, idx);
        prf(p, r, in, s.sk_prf);
        fill_pattern(root, 32, 200 + i);
        fill_pattern(m, mlen, 300 + i);
        j_obj(NULL);
        j_hex("r", r, p->n);
        j_hex("root", root, p->n);
        j_u64("idx", idx);
        j_hex("m", m, mlen);
        hash_message(p, out, r, root, idx, mbuf, mlen);
        j_hex("out", out, p->n);
        j_obj_end();
    }
    j_arr_end();

    j_obj_end();
    putchar('\n');
    return 0;
}

/* ------------------------------------------------------------------------ */
/* wots: WOTS+ keygen / sign / pk-from-sig, L-tree and leaf                  */
/* ------------------------------------------------------------------------ */

/* Records the L-tree rows; mirrors reference l_tree() and is checked against it. */
static unsigned ltree_rows(const xmss_params *p, unsigned char *rows, unsigned *row_len,
                           const unsigned char *wots_pk, const unsigned char *pub_seed,
                           const uint32_t addr_in[8])
{
    unsigned l = p->wots_len, i, height = 0, nrows = 0;
    unsigned char *cur = xmalloc(p->wots_sig_bytes);
    uint32_t addr[8];
    memcpy(addr, addr_in, sizeof(addr));
    memcpy(cur, wots_pk, p->wots_sig_bytes);
    while (l > 1) {
        unsigned parent = l >> 1;
        set_tree_height(addr, height);
        for (i = 0; i < parent; i++) {
            set_tree_index(addr, i);
            thash_h(p, cur + i * p->n, cur + 2 * i * p->n, pub_seed, addr);
        }
        if (l & 1) {
            memcpy(cur + parent * p->n, cur + (l - 1) * p->n, p->n);
            l = parent + 1;
        }
        else {
            l = parent;
        }
        height++;
        memcpy(rows + nrows * p->wots_sig_bytes, cur, l * p->n);
        row_len[nrows++] = l;
    }
    free(cur);
    return nrows;
}

static void parse_words(uint32_t w[8], const char *str)
{
    char *list = strdup(str), *tok, *save = NULL;
    int i = 0;
    for (tok = strtok_r(list, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        if (i >= 8) die("address needs 8 words");
        w[i++] = (uint32_t)parse_u64(tok);
    }
    if (i != 8) die("address needs 8 words");
    free(list);
}

static int cmd_wots(const char *hexseed, const char *param, unsigned layer,
                    unsigned long long tree, unsigned ots, const char *msghex,
                    const char *ots_words, const char *ltree_words)
{
    pset ps;
    seeds s;
    xmss_params *p;
    uint32_t ots_addr[8] = {0}, ltree_addr[8] = {0}, a[8];
    unsigned char *sk, *pk, *sig, *pk2, *rows, *tmp;
    unsigned char leaf[64], leaf2[64], *msg;
    int *lengths;
    unsigned row_len[16], nrows, i;
    size_t mlen;

    load_params(&ps, param);
    p = &ps.p;
    load_seeds(&s, p, hexseed);
    if (msghex) {
        msg = parse_bytes(msghex, &mlen);
        if (mlen != p->n) die("WOTS message must be n bytes");
    }
    else {
        msg = xmalloc(p->n);
        fill_pattern(msg, p->n, 7);
    }
    sk = xmalloc(p->wots_sig_bytes);
    pk = xmalloc(p->wots_sig_bytes);
    pk2 = xmalloc(p->wots_sig_bytes);
    sig = xmalloc(p->wots_sig_bytes);
    tmp = xmalloc(p->wots_sig_bytes);
    rows = xmalloc(16 * p->wots_sig_bytes);
    lengths = xmalloc(p->wots_len * sizeof(int));

    set_layer_addr(ots_addr, layer);
    set_tree_addr(ots_addr, tree);
    set_type(ots_addr, XMSS_ADDR_TYPE_OTS);
    set_ots_addr(ots_addr, ots);
    copy_subtree_addr(ltree_addr, ots_addr);
    set_type(ltree_addr, XMSS_ADDR_TYPE_LTREE);
    set_ltree_addr(ltree_addr, ots);
    /* Optional raw address words (e.g. to mirror reference test/vectors.c). */
    if (ots_words) parse_words(ots_addr, ots_words);
    if (ltree_words) parse_words(ltree_addr, ltree_words);

    memcpy(a, ots_addr, sizeof(a));
    expand_seed(p, sk, s.sk_seed, s.pub_seed, a);
    memcpy(a, ots_addr, sizeof(a));
    wots_pkgen(p, pk, s.sk_seed, s.pub_seed, a);
    chain_lengths(p, lengths, msg);
    memcpy(a, ots_addr, sizeof(a));
    wots_sign(p, sig, msg, s.sk_seed, s.pub_seed, a);
    memcpy(a, ots_addr, sizeof(a));
    wots_pk_from_sig(p, pk2, sig, msg, s.pub_seed, a);
    check(!memcmp(pk, pk2, p->wots_sig_bytes), "WOTS pk_from_sig == pk");

    /* L-tree: reference l_tree (destroys its input) vs recorded rows */
    memcpy(tmp, pk, p->wots_sig_bytes);
    memcpy(a, ltree_addr, sizeof(a));
    l_tree(p, leaf, tmp, s.pub_seed, a);
    nrows = ltree_rows(p, rows, row_len, pk, s.pub_seed, ltree_addr);
    check(row_len[nrows - 1] == 1 && !memcmp(rows + (nrows - 1) * p->wots_sig_bytes, leaf, p->n),
          "L-tree rows end in reference l_tree output");
    {
        uint32_t la[8], oa[8];
        memcpy(la, ltree_addr, sizeof(la));
        memcpy(oa, ots_addr, sizeof(oa));
        gen_leaf_wots(p, leaf2, s.sk_seed, s.pub_seed, la, oa);
        check(!memcmp(leaf, leaf2, p->n), "gen_leaf_wots == l_tree(wots_pkgen)");
    }

    j_obj(NULL);
    j_str("kind", "wots");
    j_params(&ps);
    j_seeds(&s, p);
    j_u64("layer", layer);
    j_u64("tree", tree);
    j_u64("ots_index", ots);
    j_addr("ots_addr", ots_addr);
    j_addr("ltree_addr", ltree_addr);
    j_hex_list("sk", sk, p->wots_len, p->n);
    j_hex_list("pk", pk, p->wots_len, p->n);
    j_hex("msg", msg, p->n);
    j_arr("chain_lengths");
    for (i = 0; i < p->wots_len; i++) j_u64(NULL, (unsigned)lengths[i]);
    j_arr_end();
    j_hex_list("sig", sig, p->wots_len, p->n);
    j_bool("pk_from_sig_matches", 1);
    j_arr("ltree_rows");
    for (i = 0; i < nrows; i++) {
        j_hex_list(NULL, rows + i * p->wots_sig_bytes, row_len[i], p->n);
    }
    j_arr_end();
    j_hex("leaf", leaf, p->n);
    j_obj_end();
    putchar('\n');
    return 0;
}

/* ------------------------------------------------------------------------ */
/* Node table for one XMSS (sub)tree                                         */
/* ------------------------------------------------------------------------ */

/* Builds every node of the subtree at (layer, tree): level 0 = the 2^h'
   leaves (reference gen_leaf_wots), level k+1 node i = reference thash_h of
   level-k nodes 2i, 2i+1 with hash-tree address (height k, index i) -- the
   same addressing as reference treehash(). Level-major layout, leaves first,
   root last.

   Leaves are computed by forked worker processes writing into a shared
   mapping (one per CPU in the affinity mask, or $XMSS_HARNESS_PROCS).
   Processes rather than threads: OpenSSL 3's one-shot SHA256() goes through
   EVP_Q_digest() (an algorithm fetch per call), which scales poorly across
   threads. Free the result with free_tree(). */
static size_t tree_bytes(const xmss_params *p)
{
    return ((2UL << p->tree_height) - 1) * p->n;
}

static int worker_count(void)
{
    const char *e = getenv("XMSS_HARNESS_PROCS");
    cpu_set_t set;
    if (e && atoi(e) > 0) {
        return atoi(e);
    }
    if (sched_getaffinity(0, sizeof(set), &set) == 0) {
        return CPU_COUNT(&set);
    }
    return 1;
}

static void gen_leaves(const xmss_params *p, const seeds *s, unsigned layer,
                       unsigned long long tree, unsigned char *nodes,
                       long first, long step, long nleaves)
{
    long idx;
    for (idx = first; idx < nleaves; idx += step) {
        uint32_t ots_addr[8] = {0}, ltree_addr[8] = {0};
        set_layer_addr(ots_addr, layer);
        set_tree_addr(ots_addr, tree);
        copy_subtree_addr(ltree_addr, ots_addr);
        set_type(ots_addr, XMSS_ADDR_TYPE_OTS);
        set_type(ltree_addr, XMSS_ADDR_TYPE_LTREE);
        set_ltree_addr(ltree_addr, (uint32_t)idx);
        set_ots_addr(ots_addr, (uint32_t)idx);
        gen_leaf_wots(p, nodes + idx * p->n, s->sk_seed, s->pub_seed, ltree_addr, ots_addr);
    }
}

static unsigned char *build_tree(const xmss_params *p, const seeds *s,
                                 unsigned layer, unsigned long long tree)
{
    long nleaves = 1L << p->tree_height, cnt, off_prev, off_cur, i;
    unsigned lvl;
    int w, nw = worker_count();
    unsigned char *nodes = mmap(NULL, tree_bytes(p), PROT_READ | PROT_WRITE,
                                MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (nodes == MAP_FAILED) {
        die("mmap failed");
    }
    if (nw > nleaves / 64) {
        nw = 1;
    }
    if (nw <= 1) {
        gen_leaves(p, s, layer, tree, nodes, 0, 1, nleaves);
    }
    else {
        pid_t *pids = xmalloc(nw * sizeof(pid_t));
        fflush(stdout);
        fflush(stderr);
        for (w = 0; w < nw; w++) {
            pids[w] = fork();
            if (pids[w] < 0) {
                die("fork failed");
            }
            if (pids[w] == 0) {
                gen_leaves(p, s, layer, tree, nodes, w, nw, nleaves);
                _exit(0);
            }
        }
        for (w = 0; w < nw; w++) {
            int st;
            if (waitpid(pids[w], &st, 0) != pids[w] || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
                die("leaf worker failed");
            }
        }
        free(pids);
    }
    off_prev = 0;
    off_cur = nleaves;
    cnt = nleaves;
    for (lvl = 0; lvl < p->tree_height; lvl++) {
        for (i = 0; i < cnt / 2; i++) {
            uint32_t node_addr[8] = {0};
            set_layer_addr(node_addr, layer);
            set_tree_addr(node_addr, tree);
            set_type(node_addr, XMSS_ADDR_TYPE_HASHTREE);
            set_tree_height(node_addr, lvl);
            set_tree_index(node_addr, (uint32_t)i);
            thash_h(p, nodes + (off_cur + i) * p->n, nodes + (off_prev + 2 * i) * p->n,
                    s->pub_seed, node_addr);
        }
        off_prev = off_cur;
        off_cur += cnt / 2;
        cnt /= 2;
    }
    return nodes;
}

static void free_tree(const xmss_params *p, unsigned char *nodes)
{
    if (nodes) {
        munmap(nodes, tree_bytes(p));
    }
}

static const unsigned char *tree_root(const xmss_params *p, const unsigned char *nodes)
{
    return nodes + ((2UL << p->tree_height) - 2) * p->n;
}

static void tree_auth(const xmss_params *p, const unsigned char *nodes, uint32_t leaf,
                      unsigned char *auth)
{
    unsigned long off = 0, cnt = 1UL << p->tree_height;
    unsigned lvl;
    for (lvl = 0; lvl < p->tree_height; lvl++) {
        memcpy(auth + lvl * p->n, nodes + (off + (((unsigned long)leaf >> lvl) ^ 1)) * p->n, p->n);
        off += cnt;
        cnt >>= 1;
    }
}

/* ------------------------------------------------------------------------ */
/* subtree: all leaves / nodes / root / auth paths of one XMSS (sub)tree     */
/* ------------------------------------------------------------------------ */

static int cmd_subtree(const char *hexseed, const char *param, unsigned layer,
                       unsigned long long tree, const char *auth_list, int dump_nodes)
{
    pset ps;
    seeds s;
    xmss_params *p;
    uint32_t subtree_addr[8] = {0};
    unsigned char *nodes, root[64], *auth, *auth2;
    unsigned long nleaves, lvl, off, cnt;
    unsigned h;

    load_params(&ps, param);
    p = &ps.p;
    load_seeds(&s, p, hexseed);
    h = p->tree_height;
    nleaves = 1UL << h;

    set_layer_addr(subtree_addr, layer);
    set_tree_addr(subtree_addr, tree);

    /* Reference treehash for the root (leaf 0 auth path checked below). */
    auth = xmalloc(h * p->n);
    auth2 = xmalloc(h * p->n);
    treehash(p, root, auth, s.sk_seed, s.pub_seed, 0, subtree_addr);
    nodes = build_tree(p, &s, layer, tree);
    check(!memcmp(tree_root(p, nodes), root, p->n), "node-table root == reference treehash root");
    tree_auth(p, nodes, 0, auth2);
    check(!memcmp(auth, auth2, h * p->n), "node-table auth path == reference treehash (leaf 0)");

    j_obj(NULL);
    j_str("kind", "subtree");
    j_params(&ps);
    j_seeds(&s, p);
    j_u64("layer", layer);
    j_u64("tree", tree);
    j_hex("root", root, p->n);

    if (dump_nodes) {
        j_arr("levels");
        off = 0;
        cnt = nleaves;
        for (lvl = 0; lvl <= h; lvl++) {
            j_hex_list(NULL, nodes + off * p->n, cnt, p->n);
            off += cnt;
            cnt /= 2;
        }
        j_arr_end();
    }

    if (auth_list && *auth_list) {
        char *list = strdup(auth_list), *tok, *save = NULL;
        j_arr("auth_paths");
        for (tok = strtok_r(list, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
            unsigned long leaf = (unsigned long)parse_u64(tok);
            unsigned char r2[64];
            if (leaf >= nleaves) die("auth leaf out of range");
            /* reference treehash, cross-checked against the node table */
            treehash(p, r2, auth, s.sk_seed, s.pub_seed, (uint32_t)leaf, subtree_addr);
            check(!memcmp(r2, root, p->n), "treehash root independent of leaf_idx");
            tree_auth(p, nodes, (uint32_t)leaf, auth2);
            check(!memcmp(auth, auth2, h * p->n), "node-table auth path == reference treehash");
            j_obj(NULL);
            j_u64("leaf", leaf);
            j_hex_list("auth", auth, h, p->n);
            j_obj_end();
        }
        j_arr_end();
        free(list);
    }
    j_obj_end();
    putchar('\n');
    free_tree(p, nodes);
    return 0;
}

/* ------------------------------------------------------------------------ */
/* keygen / sign / verify                                                    */
/* ------------------------------------------------------------------------ */

static void make_pk(const pset *ps, unsigned char *pk_oid, const unsigned char *root,
                    const unsigned char *pub_seed)
{
    ull_to_bytes(pk_oid, XMSS_OID_LEN, ps->oid);
    memcpy(pk_oid + XMSS_OID_LEN, root, ps->p.n);
    memcpy(pk_oid + XMSS_OID_LEN + ps->p.n, pub_seed, ps->p.n);
}

static int cmd_keygen(const char *hexseed, const char *param, int parallel)
{
    pset ps;
    seeds s;
    xmss_params *p;
    unsigned char *pk, *sk, *seedbuf;

    load_params(&ps, param);
    p = &ps.p;
    load_seeds(&s, p, hexseed);
    pk = xmalloc(XMSS_OID_LEN + p->pk_bytes);
    sk = xmalloc(XMSS_OID_LEN + p->sk_bytes);
    seedbuf = xmalloc(3 * p->n);
    memcpy(seedbuf, s.sk_seed, 3 * p->n);

    ull_to_bytes(pk, XMSS_OID_LEN, ps.oid);
    ull_to_bytes(sk, XMSS_OID_LEN, ps.oid);
    if (!parallel) {
        /* Reference seeded keygen (xmss_core.c, the non-BDS core). */
        xmssmt_core_seed_keypair(p, pk + XMSS_OID_LEN, sk + XMSS_OID_LEN, seedbuf);
    }
    else {
        /* Same root via the parallel node table (top tree: layer d-1, tree 0). */
        unsigned char *nodes = build_tree(p, &s, p->d - 1, 0);
        make_pk(&ps, pk, tree_root(p, nodes), s.pub_seed);
        memcpy(sk + XMSS_OID_LEN + p->index_bytes, seedbuf, 2 * p->n);
        memcpy(sk + XMSS_OID_LEN + p->index_bytes + 2 * p->n, tree_root(p, nodes), p->n);
        memcpy(sk + XMSS_OID_LEN + p->index_bytes + 3 * p->n, s.pub_seed, p->n);
        free_tree(p, nodes);
    }

    j_obj(NULL);
    j_str("kind", "keygen");
    j_str("generator", parallel ? "node-table (reference gen_leaf_wots/thash_h)" : "reference xmssmt_core_seed_keypair");
    j_params(&ps);
    j_seeds(&s, p);
    j_hex("root", pk + XMSS_OID_LEN, p->n);
    j_hex("pk", pk, XMSS_OID_LEN + p->pk_bytes);
    j_hex("sk_ref", sk, XMSS_OID_LEN + p->sk_bytes);
    j_obj_end();
    putchar('\n');
    return 0;
}

/* Verification with recording of intermediate values. Mirrors
   xmssmt_core_sign_open(); its result is cross-checked against it. */
static int verify_trace(const pset *ps, const unsigned char *pk /* no OID */,
                        const unsigned char *sig, const unsigned char *msg, size_t mlen,
                        int emit)
{
    const xmss_params *p = &ps->p;
    const unsigned char *pub_root = pk, *pub_seed = pk + p->n;
    unsigned char *mbuf = xmalloc(p->padding_len + 3 * p->n + mlen);
    unsigned char *wots_pk = xmalloc(p->wots_sig_bytes);
    unsigned char root[64], leaf[64];
    unsigned long long idx, idx_full;
    uint32_t idx_leaf, ots_addr[8] = {0}, ltree_addr[8] = {0}, node_addr[8] = {0};
    unsigned i;
    int ok;

    set_type(ots_addr, XMSS_ADDR_TYPE_OTS);
    set_type(ltree_addr, XMSS_ADDR_TYPE_LTREE);
    set_type(node_addr, XMSS_ADDR_TYPE_HASHTREE);

    idx_full = idx = bytes_to_ull(sig, p->index_bytes);
    memcpy(mbuf + p->padding_len + 3 * p->n, msg, mlen);
    hash_message(p, root, sig + p->index_bytes, pk, idx, mbuf, mlen);
    if (emit) {
        j_obj("trace");
        j_u64("idx", idx_full);
        j_hex("r", sig + p->index_bytes, p->n);
        j_hex("msg_digest", root, p->n);
        j_arr("layers");
    }
    sig += p->index_bytes + p->n;
    for (i = 0; i < p->d; i++) {
        idx_leaf = (uint32_t)(idx & ((1ULL << p->tree_height) - 1));
        idx = idx >> p->tree_height;
        set_layer_addr(ots_addr, i);
        set_layer_addr(ltree_addr, i);
        set_layer_addr(node_addr, i);
        set_tree_addr(ots_addr, idx);
        set_tree_addr(ltree_addr, idx);
        set_tree_addr(node_addr, idx);
        set_ots_addr(ots_addr, idx_leaf);
        if (emit) {
            j_obj(NULL);
            j_u64("layer", i);
            j_u64("tree", idx);
            j_u64("leaf_index", idx_leaf);
            j_hex("wots_msg", root, p->n);
        }
        wots_pk_from_sig(p, wots_pk, sig, root, pub_seed, ots_addr);
        sig += p->wots_sig_bytes;
        set_ltree_addr(ltree_addr, idx_leaf);
        l_tree(p, leaf, wots_pk, pub_seed, ltree_addr);
        compute_root(p, root, leaf, idx_leaf, sig, pub_seed, node_addr);
        sig += p->tree_height * p->n;
        if (emit) {
            j_hex("leaf_node", leaf, p->n);
            j_hex("root", root, p->n);
            j_obj_end();
        }
    }
    ok = !memcmp(root, pub_root, p->n);
    if (emit) {
        j_arr_end();
        j_obj_end();
    }
    free(mbuf);
    free(wots_pk);
    return ok;
}

/* Reference verification (unmodified xmssmt_core_sign_open). */
static int ref_verify(const pset *ps, const unsigned char *pk /* no OID */,
                      const unsigned char *sig, size_t siglen,
                      const unsigned char *msg, size_t mlen)
{
    const xmss_params *p = &ps->p;
    unsigned char *sm, *m;
    unsigned long long out_len;
    int ret;
    if (siglen != p->sig_bytes) {
        return 0;
    }
    sm = xmalloc(p->sig_bytes + mlen);
    m = xmalloc(p->sig_bytes + mlen);
    memcpy(sm, sig, p->sig_bytes);
    memcpy(sm + p->sig_bytes, msg, mlen);
    ret = xmssmt_core_sign_open(p, m, &out_len, sm, p->sig_bytes + mlen, pk);
    if (ret == 0 && (out_len != mlen || memcmp(m, msg, mlen))) {
        ret = -1;
    }
    free(sm);
    free(m);
    return ret == 0;
}

static int cmd_sign(const char *hexseed, const char *param, unsigned long long idx,
                    const char *msghex, const char *roothex, int no_trace)
{
    pset ps;
    seeds s;
    xmss_params *p, p_sign;
    unsigned char *sk, *sm, *msg, *root, *pk_oid;
    unsigned long long smlen, max_idx;
    size_t mlen, rlen;
    int ret, ok_ref, ok_trace, last;

    load_params(&ps, param);
    p = &ps.p;
    load_seeds(&s, p, hexseed);
    msg = parse_bytes(msghex, &mlen);
    max_idx = (1ULL << p->full_height) - 1;
    if (idx > max_idx) die("idx out of range");

    sk = xmalloc(p->sk_bytes);
    pk_oid = xmalloc(XMSS_OID_LEN + p->pk_bytes);
    if (roothex) {
        root = parse_bytes(roothex, &rlen);
        if (rlen != p->n) die("--root must be n bytes");
    }
    else {
        unsigned char *seedbuf = xmalloc(3 * p->n);
        root = xmalloc(2 * p->n);
        memcpy(seedbuf, s.sk_seed, 3 * p->n);
        xmssmt_core_seed_keypair(p, root, sk, seedbuf);
        free(seedbuf);
    }
    make_pk(&ps, pk_oid, root, s.pub_seed);

    /* Reference non-BDS sk: idx || SK_SEED || SK_PRF || root || PUB_SEED. */
    ull_to_bytes(sk, p->index_bytes, idx);
    memcpy(sk + p->index_bytes, s.sk_seed, p->n);
    memcpy(sk + p->index_bytes + p->n, s.sk_prf, p->n);
    memcpy(sk + p->index_bytes + 2 * p->n, root, p->n);
    memcpy(sk + p->index_bytes + 3 * p->n, s.pub_seed, p->n);

    /* xmssmt_core_sign() wipes the key *before* signing when idx == 2^h - 1
       (xmss-reference 171ccbd), producing an invalid signature. Its only use
       of params->full_height is that exhaustion check, so for the last index
       we sign with a params copy whose full_height is one larger; everything
       else is identical. The result is verified with the unmodified params. */
    p_sign = *p;
    last = (idx == max_idx);
    if (last) {
        p_sign.full_height = p->full_height + 1;
    }
    sm = xmalloc(p->sig_bytes + mlen);
    ret = xmssmt_core_sign(&p_sign, sk, sm, &smlen, msg, mlen);
    if (ret != 0 || smlen != p->sig_bytes + mlen) die("xmssmt_core_sign failed");
    /* idx + 1 is stored in index_bytes bytes, so for h = 40 (5-byte index)
       the value after the last index, 2^40, wraps to 0. */
    check(bytes_to_ull(sk, p->index_bytes) ==
              (p->index_bytes >= 8 ? idx + 1
                                   : (idx + 1) & ((1ULL << (8 * p->index_bytes)) - 1)),
          "sk index advanced");

    ok_ref = ref_verify(&ps, pk_oid + XMSS_OID_LEN, sm, p->sig_bytes, msg, mlen);
    check(ok_ref, "reference verification of fresh signature");

    j_obj(NULL);
    j_str("kind", "signature");
    j_params(&ps);
    j_seeds(&s, p);
    j_hex("pk", pk_oid, XMSS_OID_LEN + p->pk_bytes);
    j_u64("idx", idx);
    j_hex("msg", msg, mlen);
    j_hex("sig", sm, p->sig_bytes);
    j_bool("ref_verify", ok_ref);
    j_bool("signed_with_last_index_workaround", last);
    if (!no_trace) {
        ok_trace = verify_trace(&ps, pk_oid + XMSS_OID_LEN, sm, msg, mlen, 1);
        check(ok_trace, "traced verification agrees with reference");
    }
    j_obj_end();
    putchar('\n');
    return 0;
}

/* Signs with the reference exactly as a user would (including the
   exhaustion handling) and reports what happens; used to document the
   last-index behaviour. */
static int cmd_sign_raw(const char *hexseed, const char *param, unsigned long long idx,
                        const char *msghex)
{
    pset ps;
    seeds s;
    xmss_params *p;
    unsigned char *sk, *sm, *msg, *seedbuf, *pk;
    unsigned long long smlen;
    size_t mlen;
    int ret, ok;

    load_params(&ps, param);
    p = &ps.p;
    load_seeds(&s, p, hexseed);
    msg = parse_bytes(msghex, &mlen);
    sk = xmalloc(p->sk_bytes);
    pk = xmalloc(p->pk_bytes);
    seedbuf = xmalloc(3 * p->n);
    memcpy(seedbuf, s.sk_seed, 3 * p->n);
    xmssmt_core_seed_keypair(p, pk, sk, seedbuf);
    ull_to_bytes(sk, p->index_bytes, idx);
    sm = xmalloc(p->sig_bytes + mlen);
    ret = xmssmt_core_sign(p, sk, sm, &smlen, msg, mlen);
    ok = (ret == 0) && ref_verify(&ps, pk, sm, p->sig_bytes, msg, mlen);
    j_obj(NULL);
    j_str("kind", "sign_raw");
    j_str("param", ps.name);
    j_u64("idx", idx);
    j_u64("ret", (unsigned long long)(long long)ret);
    j_hex("sig_index_field", sm, p->index_bytes);
    j_hex("sk_after", sk, p->sk_bytes);
    j_bool("verifies", ok);
    j_obj_end();
    putchar('\n');
    return 0;
}

/* sign-batch: signs many (idx, msg) pairs for one key, computing each
   needed subtree once (parallel node table). Every signature is assembled
   from reference primitives (prf, hash_message, wots_sign) plus auth paths
   from the node table, and is then checked with the unmodified reference
   verifier. With --cross-check it is also compared byte-for-byte with the
   reference signer xmssmt_core_sign() (costs d subtree builds per sig). */
typedef struct {
    unsigned long long idx;
    unsigned char *msg;
    size_t mlen;
    unsigned char *sig;
} batch_item;

static int cmp_u64(const void *a, const void *b)
{
    const unsigned long long *x = a, *y = b;
    if (x[0] != y[0]) return x[0] < y[0] ? -1 : 1;
    if (x[1] != y[1]) return x[1] < y[1] ? -1 : 1;
    return 0;
}

static int cmd_sign_batch(const char *hexseed, const char *param, const char *idx_list,
                          const char *msg_list, const char *roothex, int cross, int no_trace)
{
    pset ps;
    seeds s;
    xmss_params *p;
    batch_item *items = NULL;
    size_t nitems = 0, nmsgs = 0, i, j, k;
    unsigned char **msgs = NULL, *root, *pk_oid, *top;
    size_t *mlens = NULL;
    unsigned long long (*need)[2], max_idx, mask;
    size_t nneed = 0;
    char *list, *tok, *save = NULL;
    unsigned h, L;

    load_params(&ps, param);
    p = &ps.p;
    load_seeds(&s, p, hexseed);
    h = p->tree_height;
    mask = (1ULL << h) - 1;
    max_idx = (1ULL << p->full_height) - 1;

    /* messages: comma separated hex ("" or "-" = empty); 1 msg = all items */
    list = strdup(msg_list);
    for (tok = list;; ) {
        char *c = strchr(tok, ',');
        if (c) *c = 0;
        msgs = realloc(msgs, (nmsgs + 1) * sizeof(*msgs));
        mlens = realloc(mlens, (nmsgs + 1) * sizeof(*mlens));
        msgs[nmsgs] = parse_bytes(strcmp(tok, "-") ? tok : "", &mlens[nmsgs]);
        nmsgs++;
        if (!c) break;
        tok = c + 1;
    }
    free(list);
    list = strdup(idx_list);
    for (tok = strtok_r(list, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        items = realloc(items, (nitems + 1) * sizeof(*items));
        items[nitems].idx = parse_u64(tok);
        if (items[nitems].idx > max_idx) die("idx out of range");
        nitems++;
    }
    free(list);
    if (nmsgs != 1 && nmsgs != nitems) die("need one message, or one per index");
    for (i = 0; i < nitems; i++) {
        items[i].msg = msgs[nmsgs == 1 ? 0 : i];
        items[i].mlen = mlens[nmsgs == 1 ? 0 : i];
        items[i].sig = xmalloc(p->sig_bytes);
    }

    /* pk: top tree (layer d-1, tree 0) */
    pk_oid = xmalloc(XMSS_OID_LEN + p->pk_bytes);
    if (roothex) {
        size_t rlen;
        root = parse_bytes(roothex, &rlen);
        if (rlen != p->n) die("--root must be n bytes");
        top = NULL;
    }
    else {
        top = build_tree(p, &s, p->d - 1, 0);
        root = xmalloc(p->n);
        memcpy(root, tree_root(p, top), p->n);
    }
    make_pk(&ps, pk_oid, root, s.pub_seed);

    /* the distinct (layer, tree) pairs needed */
    need = xmalloc(nitems * p->d * sizeof(*need));
    for (i = 0; i < nitems; i++) {
        unsigned long long t = items[i].idx;
        for (L = 0; L < p->d; L++) {
            t >>= h;
            need[nneed][0] = L;
            need[nneed][1] = t;
            nneed++;
        }
    }
    qsort(need, nneed, sizeof(*need), cmp_u64);
    for (i = 0, j = 0; i < nneed; i++) {
        if (j == 0 || need[i][0] != need[j - 1][0] || need[i][1] != need[j - 1][1]) {
            need[j][0] = need[i][0];
            need[j][1] = need[i][1];
            j++;
        }
    }
    nneed = j;
    fprintf(stderr, "sign-batch %s: %zu signatures, %zu distinct subtrees\n", ps.name, nitems, nneed);

    /* Fill in auth paths and remember subtree roots (wots messages). */
    {
        unsigned char *roots = xmalloc(nneed * p->n);
        for (k = 0; k < nneed; k++) {
            unsigned char *nodes;
            L = (unsigned)need[k][0];
            if (top && L == p->d - 1 && need[k][1] == 0) {
                nodes = top;
            }
            else {
                fprintf(stderr, "  building layer %u tree %llu\n", L, need[k][1]);
                nodes = build_tree(p, &s, L, need[k][1]);
            }
            memcpy(roots + k * p->n, tree_root(p, nodes), p->n);
            if (L == p->d - 1) {
                check(!memcmp(roots + k * p->n, root, p->n), "top subtree root == pk root");
            }
            for (i = 0; i < nitems; i++) {
                unsigned long long t = items[i].idx >> (h * L);
                uint32_t leaf = (uint32_t)(t & mask);
                if ((t >> h) != need[k][1]) continue;
                tree_auth(p, nodes, leaf,
                          items[i].sig + p->index_bytes + p->n
                          + L * (p->wots_sig_bytes + h * p->n) + p->wots_sig_bytes);
            }
            if (nodes != top) free_tree(p, nodes);
        }

        /* R, message digest, WOTS signatures */
        for (i = 0; i < nitems; i++) {
            unsigned char idx32[32], wmsg[64];
            unsigned char *sig = items[i].sig;
            unsigned char *mbuf = xmalloc(p->padding_len + 3 * p->n + items[i].mlen);
            unsigned long long idx = items[i].idx;
            ull_to_bytes(sig, p->index_bytes, idx);
            ull_to_bytes(idx32, 32, idx);
            prf(p, sig + p->index_bytes, idx32, s.sk_prf);
            memcpy(mbuf + p->padding_len + 3 * p->n, items[i].msg, items[i].mlen);
            hash_message(p, wmsg, sig + p->index_bytes, root, idx, mbuf, items[i].mlen);
            free(mbuf);
            for (L = 0; L < p->d; L++) {
                uint32_t ots_addr[8] = {0};
                unsigned long long t = idx >> (h * L);
                set_layer_addr(ots_addr, L);
                set_tree_addr(ots_addr, t >> h);
                set_type(ots_addr, XMSS_ADDR_TYPE_OTS);
                set_ots_addr(ots_addr, (uint32_t)(t & mask));
                wots_sign(p, sig + p->index_bytes + p->n + L * (p->wots_sig_bytes + h * p->n),
                          wmsg, s.sk_seed, s.pub_seed, ots_addr);
                if (L + 1 < p->d) {
                    /* root of this layer's subtree = next layer's WOTS message */
                    for (k = 0; k < nneed; k++) {
                        if (need[k][0] == L && need[k][1] == (t >> h)) break;
                    }
                    check(k < nneed, "subtree root available");
                    memcpy(wmsg, roots + k * p->n, p->n);
                }
            }
        }
        free(roots);
    }

    for (i = 0; i < nitems; i++) {
        int ok = ref_verify(&ps, pk_oid + XMSS_OID_LEN, items[i].sig, p->sig_bytes,
                            items[i].msg, items[i].mlen);
        int same = -1;
        check(ok, "reference verification of batch signature");
        if (cross) {
            xmss_params p_sign = *p;
            unsigned char *sk = xmalloc(p->sk_bytes);
            unsigned char *sm = xmalloc(p->sig_bytes + items[i].mlen);
            unsigned long long smlen;
            if (items[i].idx == max_idx) p_sign.full_height++; /* see cmd_sign */
            ull_to_bytes(sk, p->index_bytes, items[i].idx);
            memcpy(sk + p->index_bytes, s.sk_seed, 2 * p->n);
            memcpy(sk + p->index_bytes + 2 * p->n, root, p->n);
            memcpy(sk + p->index_bytes + 3 * p->n, s.pub_seed, p->n);
            if (xmssmt_core_sign(&p_sign, sk, sm, &smlen, items[i].msg, items[i].mlen))
                die("xmssmt_core_sign failed");
            same = !memcmp(sm, items[i].sig, p->sig_bytes);
            check(same, "batch signature == reference xmssmt_core_sign output");
            free(sk);
            free(sm);
        }
        j_obj(NULL);
        j_str("kind", "signature");
        j_str("generator", "sign-batch");
        j_params(&ps);
        j_seeds(&s, p);
        j_hex("pk", pk_oid, XMSS_OID_LEN + p->pk_bytes);
        j_u64("idx", items[i].idx);
        j_hex("msg", items[i].msg, items[i].mlen);
        j_hex("sig", items[i].sig, p->sig_bytes);
        j_bool("ref_verify", ok);
        if (cross) j_bool("matches_ref_sign", same);
        if (!no_trace) {
            check(verify_trace(&ps, pk_oid + XMSS_OID_LEN, items[i].sig, items[i].msg,
                               items[i].mlen, 1), "traced verification");
        }
        j_obj_end();
        putchar('\n');
        fflush(stdout);
    }
    return 0;
}

static int cmd_verify(const char *param, const char *pkarg, const char *msgarg,
                      const char *sigarg, int trace)
{
    pset ps;
    unsigned char *pk, *msg, *sig;
    const unsigned char *pk_raw;
    size_t pklen, mlen, siglen;
    int ok;

    load_params(&ps, param);
    pk = parse_bytes(pkarg, &pklen);
    msg = parse_bytes(msgarg, &mlen);
    sig = parse_bytes(sigarg, &siglen);
    if (pklen == XMSS_OID_LEN + ps.p.pk_bytes) {
        if (bytes_to_ull(pk, XMSS_OID_LEN) != ps.oid) {
            j_obj(NULL);
            j_bool("valid", 0);
            j_str("reason", "pk OID does not match parameter set");
            j_obj_end();
            putchar('\n');
            return 1;
        }
        pk_raw = pk + XMSS_OID_LEN;
    }
    else if (pklen == ps.p.pk_bytes) {
        pk_raw = pk;
    }
    else {
        die("pk must be 4+2n bytes (with OID) or 2n bytes");
    }
    ok = ref_verify(&ps, pk_raw, sig, siglen, msg, mlen);
    j_obj(NULL);
    j_bool("valid", ok);
    if (siglen != ps.p.sig_bytes) {
        j_str("reason", "wrong signature length");
    }
    else if (trace) {
        int ok2 = verify_trace(&ps, pk_raw, sig, msg, mlen, 1);
        check(ok2 == ok, "traced verification agrees with reference");
    }
    j_obj_end();
    putchar('\n');
    return ok ? 0 : 1;
}

/* ------------------------------------------------------------------------ */

static void usage(void)
{
    fprintf(stderr,
"usage: xmss-ref-harness <command> [options]\n"
"  prims   [--seed S]\n"
"  wots    [--seed S] --param P [--layer L] [--tree T] [--ots I] [--msg HEX32]\n"
"  subtree [--seed S] --param P [--layer L] [--tree T] [--nodes] [--auth i,j,..]\n"
"  keygen  [--seed S] --param P [--parallel]\n"
"  sign-batch [--seed S] --param P --idx-list I1,I2,.. --msg M[,M2,..] [--root HEX]\n"
"             [--cross-check] [--no-trace]   (M = hex or - for empty)\n"
"  sign    [--seed S] --param P --idx I --msg HEX [--root HEX] [--no-trace]\n"
"  sign-raw [--seed S] --param P --idx I --msg HEX   (unpatched reference sign)\n"
"  verify  --param P --pk X --msg X --sig X [--trace]   (exit 0 = valid)\n"
"S = SK_SEED||SK_PRF||PUB_SEED (3n bytes hex; default bytes 00,01,..,5f)\n"
"X = hex string, or @file for raw bytes. P = e.g. XMSSMT-SHA2_60/6_256\n");
    exit(2);
}

int main(int argc, char **argv)
{
    const char *cmd, *seed = NULL, *param = NULL, *msg = NULL, *root = NULL;
    const char *pk = NULL, *sig = NULL, *auth = NULL, *ots_words = NULL, *ltree_words = NULL;
    const char *idx_list = NULL;
    unsigned layer = 0, ots = 0;
    unsigned long long tree = 0, idx = 0;
    int have_idx = 0, nodes = 0, no_trace = 0, trace = 0, parallel = 0, cross = 0, i;

    if (argc < 2) usage();
    cmd = argv[1];
    for (i = 2; i < argc; i++) {
        const char *a = argv[i];
#define ARG() (i + 1 < argc ? argv[++i] : (usage(), (char *)NULL))
        if (!strcmp(a, "--seed")) seed = ARG();
        else if (!strcmp(a, "--param")) param = ARG();
        else if (!strcmp(a, "--layer")) layer = (unsigned)parse_u64(ARG());
        else if (!strcmp(a, "--tree")) tree = parse_u64(ARG());
        else if (!strcmp(a, "--ots")) ots = (unsigned)parse_u64(ARG());
        else if (!strcmp(a, "--idx")) { idx = parse_u64(ARG()); have_idx = 1; }
        else if (!strcmp(a, "--msg")) msg = ARG();
        else if (!strcmp(a, "--root")) root = ARG();
        else if (!strcmp(a, "--pk")) pk = ARG();
        else if (!strcmp(a, "--sig")) sig = ARG();
        else if (!strcmp(a, "--auth")) auth = ARG();
        else if (!strcmp(a, "--ots-addr")) ots_words = ARG();
        else if (!strcmp(a, "--ltree-addr")) ltree_words = ARG();
        else if (!strcmp(a, "--idx-list")) idx_list = ARG();
        else if (!strcmp(a, "--parallel")) parallel = 1;
        else if (!strcmp(a, "--cross-check")) cross = 1;
        else if (!strcmp(a, "--nodes")) nodes = 1;
        else if (!strcmp(a, "--no-trace")) no_trace = 1;
        else if (!strcmp(a, "--trace")) trace = 1;
        else usage();
#undef ARG
    }

    if (!strcmp(cmd, "prims")) return cmd_prims(seed);
    if (!param) usage();
    if (!strcmp(cmd, "wots")) return cmd_wots(seed, param, layer, tree, ots, msg, ots_words, ltree_words);
    if (!strcmp(cmd, "subtree")) return cmd_subtree(seed, param, layer, tree, auth, nodes);
    if (!strcmp(cmd, "keygen")) return cmd_keygen(seed, param, parallel);
    if (!strcmp(cmd, "sign-batch")) {
        if (!idx_list || !msg) usage();
        return cmd_sign_batch(seed, param, idx_list, msg, root, cross, no_trace);
    }
    if (!strcmp(cmd, "sign")) {
        if (!have_idx || !msg) usage();
        return cmd_sign(seed, param, idx, msg, root, no_trace);
    }
    if (!strcmp(cmd, "sign-raw")) {
        if (!have_idx || !msg) usage();
        return cmd_sign_raw(seed, param, idx, msg);
    }
    if (!strcmp(cmd, "verify")) {
        if (!pk || !sig || !msg) usage();
        return cmd_verify(param, pk, msg, sig, trace);
    }
    usage();
    return 2;
}
