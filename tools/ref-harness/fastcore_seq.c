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
 * fastcore-seq: generate a key pair with the reference BDS core
 * (xmss_core_fast.c) from a fixed seed, then sign `count` consecutive
 * indices 0, 1, ... and print one JSON object per line.
 *
 * The fast core has no seeded keygen; it draws SK_SEED||SK_PRF and then
 * PUB_SEED from randombytes(), so this program supplies a randombytes() that
 * replays the given seed. Used to check that the BDS core and the plain core
 * (xmss_core.c, used by xmss-ref-harness) produce identical signatures.
 *
 * usage: fastcore-seq PARAM COUNT MSGHEX [SEEDHEX]
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "params.h"
#include "utils.h"
#include "xmss.h"
#include "xmss_core.h"

static unsigned char seedbuf[3 * 64];
static size_t seedlen, seedoff;

void randombytes(unsigned char *x, unsigned long long xlen)
{
    if (seedoff + xlen > seedlen) {
        fprintf(stderr, "fastcore-seq: randombytes asked for more than the seed\n");
        exit(2);
    }
    memcpy(x, seedbuf + seedoff, xlen);
    seedoff += xlen;
}

static size_t unhex(unsigned char *out, size_t max, const char *s)
{
    size_t n = strlen(s) / 2, i;
    unsigned v;
    if (n > max) {
        fprintf(stderr, "hex too long\n");
        exit(2);
    }
    for (i = 0; i < n; i++) {
        if (sscanf(s + 2 * i, "%2x", &v) != 1) {
            fprintf(stderr, "bad hex\n");
            exit(2);
        }
        out[i] = (unsigned char)v;
    }
    return n;
}

static void phex(const unsigned char *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        printf("%02x", b[i]);
    }
}

int main(int argc, char **argv)
{
    xmss_params params;
    uint32_t oid;
    int mt;
    unsigned long long count, i, smlen;
    unsigned char *pk, *sk, *sm, *msg;
    size_t mlen;

    if (argc < 4) {
        fprintf(stderr, "usage: fastcore-seq PARAM COUNT MSGHEX [SEEDHEX]\n");
        return 2;
    }
    mt = !strncmp(argv[1], "XMSSMT-", 7);
    if (mt ? (xmssmt_str_to_oid(&oid, argv[1]) || xmssmt_parse_oid(&params, oid))
           : (xmss_str_to_oid(&oid, argv[1]) || xmss_parse_oid(&params, oid))) {
        fprintf(stderr, "unknown parameter set\n");
        return 2;
    }
    count = strtoull(argv[2], NULL, 0);
    msg = malloc(strlen(argv[3]) / 2 + 1);
    mlen = unhex(msg, strlen(argv[3]) / 2, argv[3]);
    if (argc > 4) {
        seedlen = unhex(seedbuf, sizeof(seedbuf), argv[4]);
    }
    else {
        for (seedlen = 0; seedlen < 3 * params.n; seedlen++) {
            seedbuf[seedlen] = (unsigned char)seedlen;
        }
    }
    if (seedlen != 3 * params.n) {
        fprintf(stderr, "seed must be 3n bytes\n");
        return 2;
    }

    pk = calloc(1, params.pk_bytes);
    sk = calloc(1, params.sk_bytes);
    sm = calloc(1, params.sig_bytes + mlen);
    if (mt) {
        xmssmt_core_keypair(&params, pk, sk);
    }
    else {
        xmss_core_keypair(&params, pk, sk);
    }
    printf("{\"param\":\"%s\",\"pk\":\"%08x", argv[1], oid);
    phex(pk, params.pk_bytes);
    printf("\"}\n");

    for (i = 0; i < count; i++) {
        int ret = mt ? xmssmt_core_sign(&params, sk, sm, &smlen, msg, mlen)
                     : xmss_core_sign(&params, sk, sm, &smlen, msg, mlen);
        printf("{\"idx\":%llu,\"ret\":%d,\"sig\":\"", i, ret);
        phex(sm, params.sig_bytes);
        printf("\"}\n");
    }
    return 0;
}
