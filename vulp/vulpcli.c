/* Copyright (C) 2025 TG11  -  AGPL-3.0-or-later (see LICENSE)
 *
 * vulpcli - standalone driver for vulp.c, used by test_vfa.py (no Python involved, so each compiler and
 * optimisation level is tested on its own):
 *
 *   vulpcli digest FILE...        every filter config + tANS: one line per file with a running CRC32 of every
 *                                 output (cost as u64 LE, filtered bytes, encoded bytes). Builds must print identical
 *                                 lines; test_vfa.py recomputes the same CRC through the _vulp extension.
 *                                 Also decodes everything back and exits 1 on any mismatch.
 *                                 Then vulp-lz (levels 6 and 9), content-defined chunking and vulp-cm (the first
 *                                 CM_DIGEST bytes, table bits 16) are hashed into the same line, and vulp-stl on the
 *                                 same prefix read as an STL file, whatever it is (0 and 4 decimals),
 *                                 vulp-obj on the same prefix, and vulp-mesh with a made-up layout of it.
 *   vulpcli fuzz FILE N SEED      encode FILE (tANS, vulp-lz, and vulp-cm on its first CM_FUZZ bytes), then decode N
 *                                 corrupted/truncated variants (every 16th one vulp-cm, every 8th vulp-stl, every 8th vulp-obj, every 16th vulp-mesh). Built with sanitizers,
 *                                 the oracle is "no crash, no sanitizer report"; prints how many were refused.
 */
#include "vulp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const struct { int id; uint8_t p[2]; size_t plen; } CONFIGS[] = {
    {VULP_F_NONE, {0, 0}, 0},   {VULP_F_DELTA, {1, 0}, 1},   {VULP_F_DELTA, {2, 0}, 1},   {VULP_F_DELTA, {4, 0}, 1},
    {VULP_F_SHUFFLE, {2, 0}, 2}, {VULP_F_SHUFFLE, {4, 0}, 2}, {VULP_F_SHUFFLE, {8, 0}, 2}, {VULP_F_SHUFFLE, {4, 1}, 2},
    {VULP_F_SHUFFLE, {8, 1}, 2}, {VULP_F_SHUFFLE, {16, 1}, 2}, {VULP_F_BCJ_X86, {0, 0}, 0}, {VULP_F_BCJ_ARM64, {0, 0}, 0},
};
#define NCONF (sizeof CONFIGS / sizeof CONFIGS[0])
#define CM_DIGEST 65536     /* vulp-cm is ~0.5 MB/s (optimised), so the digest covers a prefix of each input */
#define CM_FUZZ   1024
#define CM_BITS   16
#define STL_FUZZ  8084      /* the 84-byte header and 160 triangles */
#define OBJ_FUZZ  8192
#define MESH_FUZZ 20000     /* enough for the mesh of mesh_layout */
static const uint8_t ZIPS[] = {0x01, 0x03, 0x04, 0x06, 0x09, 0x11, 0x19, 0x22, 0x26, 0x2a};     /* vulp_deflate methods to digest */

static size_t stl_prefix(size_t n) { return n >= 84 ? 84 : 0; }
static size_t stl_count(size_t n) { return (n - stl_prefix(n)) / 50; }

/* A vulp-mesh layout that fits any n bytes (test_vfa.py has the same one): with 15000 or more, a mesh of 28-byte vertices
 * (position, normal, colour) whose triangles have one-byte vertex numbers and, per corner, a pair of u16, an f64 normal, an
 * f32 tangent and an f64 binormal; then tables of f64, i64 and i8 numbers, a track of f32 and unit quaternions of f32. Returns its size. */
static size_t mesh_layout(size_t n, uint8_t *lay)
{
    uint32_t w[96], k = 0, off = 0, i;
    if (n >= 15000) {
        uint32_t nv = (uint32_t)(n / 2 / 28), nf = (uint32_t)(n / 4 / 195), f = nv * 28;
        const uint32_t m[] = {1, 3, 4, 1, 1, 3, nv, 0, 28, 1, 2, 3, nv, 12, 28, 1, 4 | 3 << 8, 4, nv, 24, 28, 1,
                              3, 3, nf, f, 192, 3 | 5 << 8 | 1 << 12, 2, nf * 3, f + 3, 195, 3, 2 | 1 << 8 | 1 << 14, 3, nf * 3, f + 15, 195, 3,
                              5, 3, nf * 3, f + 87, 195, 3, 6 | 1 << 8 | 1 << 14, 3, nf * 3, f + 123, 195, 3};
        memcpy(w, m, sizeof m); k = sizeof m / sizeof m[0]; off = f + nf * 195;
    }
    for (i = 0; i < 5; i++) {
        uint32_t size = i < 2 || i > 3 ? 16 : i < 3 ? 2 : 8, rows = (uint32_t)((n - off) / 3 / size), ty = i == 0 ? 1 : i == 1 ? 8 : i == 2 ? 2 : 0;
        const uint32_t m[] = {0, ty << 8 | (i == 3 ? 7 : i > 3 ? 9 : 0), i > 3 ? 4 : 2, rows, off, size, 1};
        if (!rows) break;
        memcpy(w + k, m, sizeof m); k += 7; off += rows * size;
    }
    for (i = 0; i < k * 4; i++) lay[i] = (uint8_t)(w[i / 4] >> (i % 4 * 8));
    return k * 4;
}

static uint32_t crc(uint32_t c, const uint8_t *p, size_t n)    /* zlib CRC-32, bitwise: same as zlib.crc32 */
{
    size_t i;
    int k;
    c = ~c;
    for (i = 0; i < n; i++) {
        c ^= p[i];
        for (k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return ~c;
}

static uint8_t *slurp(const char *path, size_t *n)
{
    FILE *f = fopen(path, "rb");
    uint8_t *b = NULL;
    size_t cap = 0, len = 0, r;
    if (!f) return NULL;
    for (;;) {
        if (len == cap) { uint8_t *nb; cap = cap ? cap * 2 : 1 << 16; nb = (uint8_t *)realloc(b, cap); if (!nb) { free(b); fclose(f); return NULL; } b = nb; }
        r = fread(b + len, 1, cap - len, f);
        if (!r) break;
        len += r;
    }
    fclose(f);
    *n = len;
    return b ? b : (uint8_t *)malloc(1);
}

static int digest(const char *path)
{
    size_t n, c, elen;
    uint8_t *in = slurp(path, &n), *flt, *enc, *dec, *back;
    uint32_t h = 0;
    int bad = 0;
    if (!in) { fprintf(stderr, "cannot read %s\n", path); return 1; }
    flt = (uint8_t *)malloc(n + 1); dec = (uint8_t *)malloc(n + 1); back = (uint8_t *)malloc(n + 1);
    enc = (uint8_t *)malloc(vulp_tans_bound(n));
    if (!flt || !dec || !back || !enc) { fprintf(stderr, "out of memory\n"); return 1; }
    for (c = 0; c < NCONF; c++) {
        uint64_t cost;
        uint8_t cb[8];
        int i;
        if (vulp_filter_fwd(CONFIGS[c].id, CONFIGS[c].p, CONFIGS[c].plen, in, flt, n) != VULP_OK) { bad = 1; break; }
        cost = vulp_cost_order0(flt, n);
        for (i = 0; i < 8; i++) cb[i] = (uint8_t)(cost >> (8 * i));
        if (vulp_tans_encode(flt, n, enc, vulp_tans_bound(n), &elen) != VULP_OK) { bad = 1; break; }
        h = crc(h, cb, 8); h = crc(h, flt, n); h = crc(h, enc, elen);
        if (vulp_tans_decode(enc, elen, dec, n) != VULP_OK || memcmp(dec, flt, n)) { bad = 1; break; }
        if (vulp_filter_inv(CONFIGS[c].id, CONFIGS[c].p, CONFIGS[c].plen, dec, back, n) != VULP_OK || memcmp(back, in, n)) { bad = 1; break; }
        if (c == 0) printf("size=%lu tans=%lu", (unsigned long)n, (unsigned long)elen);
    }
    if (!bad) {                     /* vulp-lz at levels 6 and 9; output that would not fit in n+4096 counts as empty */
        size_t cap = vulp_lz_bound(n), llen = 0, k, nc, maxc = n / 2048 + 2;
        uint8_t *lz = (uint8_t *)malloc(cap), cb[8];
        uint64_t *cuts = (uint64_t *)malloc(maxc * sizeof(uint64_t));
        int i;
        if (!lz || !cuts || vulp_lz_encode(in, n, 6, lz, cap, &llen) != VULP_OK) bad = 1;
        else {
            if (vulp_lz_decode(lz, llen, dec, n) != VULP_OK || memcmp(dec, in, n)) bad = 1;
            if (llen > n + 4096) llen = 0;
            h = crc(h, lz, llen);
            size_t l6 = llen;
            /* level 9: the optimal parser (price-driven, much more arithmetic than the greedy levels) */
            llen = 0;
            if (vulp_lz_encode(in, n, 9, lz, cap, &llen) != VULP_OK) bad = 1;
            else if (vulp_lz_decode(lz, llen, dec, n) != VULP_OK || memcmp(dec, in, n)) bad = 1;
            if (llen > n + 4096) llen = 0;
            h = crc(h, lz, llen);
            nc = vulp_cdc(in, n, 2048, 13, 65536, cuts, maxc);
            for (k = 0; k < nc; k++) { for (i = 0; i < 8; i++) cb[i] = (uint8_t)(cuts[k] >> (8 * i)); h = crc(h, cb, 8); }
            printf(" lz=%lu cdc=%lu", (unsigned long)l6, (unsigned long)nc);
        }
        free(lz); free(cuts);
    }
    if (!bad) {                     /* vulp-cm on a prefix; output that would not fit in m+4096 counts as empty */
        size_t m = n < CM_DIGEST ? n : CM_DIGEST, clen = 0, ccap = vulp_cm_bound(m);
        uint8_t *cm = (uint8_t *)malloc(ccap);
        if (!cm || vulp_cm_encode(in, m, CM_BITS, cm, ccap, &clen) != VULP_OK) bad = 1;
        else {
            if (vulp_cm_decode(cm, clen, CM_BITS, dec, m) != VULP_OK || memcmp(dec, in, m)) bad = 1;
            if (clen > m + 4096) clen = 0;
            h = crc(h, cm, clen);
            printf(" cm=%lu", (unsigned long)clen);
        }
        free(cm);
    }
    if (!bad) {                     /* vulp-stl; output that would not fit in m+4096 counts as empty */
        size_t m = n < CM_DIGEST ? n : CM_DIGEST, slen, cap = m + 4096;
        uint8_t *st = (uint8_t *)malloc(cap);
        int places, rc;
        for (places = 0; places <= 4 && !bad; places += 4) {
            slen = 0;
            rc = st ? vulp_stl_encode(in, m, places, stl_prefix(m), stl_count(m), st, cap, &slen) : VULP_E_NOMEM;
            if (rc == VULP_E_SPACE) slen = 0;
            else if (rc != VULP_OK || vulp_stl_decode(st, slen, places, stl_prefix(m), stl_count(m), back, m) != VULP_OK
                     || memcmp(back, in, m)) bad = 1;
            h = crc(h, st, slen);
            if (!bad) printf(" stl%d=%lu", places, (unsigned long)slen);
        }
        free(st);
    }
    if (!bad) {                     /* vulp-obj, both syntaxes; output that would not fit in m+4096 counts as empty */
        size_t m = n < CM_DIGEST ? n : CM_DIGEST, olen, cap = m + 4096;
        uint8_t *ob = (uint8_t *)malloc(cap);
        int rc, syn;
        for (syn = 0; syn < 2 && !bad; syn++) {
            olen = 0;
            rc = ob ? vulp_obj_encode(in, m, syn, ob, cap, &olen) : VULP_E_NOMEM;
            if (rc == VULP_E_SPACE) olen = 0;
            else if (rc != VULP_OK || vulp_obj_decode(ob, olen, back, m) != VULP_OK || memcmp(back, in, m)) bad = 1;
            h = crc(h, ob, olen);
            if (!bad) printf(syn ? " xml=%lu" : " obj=%lu", (unsigned long)olen);
        }
        free(ob);
    }
    if (!bad) {                     /* vulp-mesh; output that would not fit in m+4096 counts as empty */
        size_t m = n < CM_DIGEST ? n : CM_DIGEST, mlen = 0, rlen = 0, cap = m + 4096, nlay;
        uint8_t *ms = (uint8_t *)malloc(cap), *rest = (uint8_t *)malloc(m + 1), lay[512];
        int rc;
        nlay = mesh_layout(m, lay);
        rc = ms && rest ? vulp_mesh_encode(in, m, lay, nlay, ms, cap, &mlen, rest, &rlen) : VULP_E_NOMEM;
        if (rc == VULP_E_SPACE) mlen = rlen = 0;
        else if (rc != VULP_OK || vulp_mesh_decode(ms, mlen, lay, nlay, rest, rlen, back, m) != VULP_OK || memcmp(back, in, m)) bad = 1;
        h = crc(h, ms, mlen); h = crc(h, rest, rlen);
        if (!bad) printf(" mesh=%lu", (unsigned long)mlen);
        free(ms); free(rest);
    }
    if (!bad) {                     /* the deflate replays of vulp-3mf */
        size_t m = n < CM_DIGEST ? n : CM_DIGEST, zlen, cap = m + m / 8 + 4096, k, sum = 0;
        uint8_t *z = (uint8_t *)malloc(cap);
        for (k = 0; k < sizeof ZIPS && !bad; k++) {
            zlen = 0;
            if (!z || vulp_deflate(in, m, ZIPS[k], z, cap, &zlen) != VULP_OK) bad = 1;
            else { h = crc(h, z, zlen); sum += zlen; }
        }
        if (!bad) printf(" zip=%lu", (unsigned long)sum);
        free(z);
    }
    printf(" digest=%08lx%s\n", (unsigned long)h, bad ? " ROUNDTRIP-FAIL" : "");
    free(in); free(flt); free(enc); free(dec); free(back);
    return bad;
}

static uint64_t rng_state;
static uint32_t rnd(void)                       /* xorshift64* */
{
    rng_state ^= rng_state >> 12; rng_state ^= rng_state << 25; rng_state ^= rng_state >> 27;
    return (uint32_t)((rng_state * 0x2545F4914F6CDD1DULL) >> 32);
}

static int fuzz(const char *path, long iters, unsigned long seed)
{
    size_t n, len[6], i, ncm, nst, nob, nms, nlay, nrest = 0;
    uint8_t *in = slurp(path, &n), *enc[6], *mut, *out, lay[512], *rest;
    long it, refused = 0, same = 0, differ = 0;
    if (!in) { fprintf(stderr, "cannot read %s\n", path); return 1; }
    if (n > (1u << 20)) n = 1u << 20;
    enc[0] = (uint8_t *)malloc(vulp_tans_bound(n)); enc[1] = (uint8_t *)malloc(vulp_lz_bound(n)); out = (uint8_t *)malloc(n + 1);
    if (!enc[0] || !enc[1] || !out) return 1;
    if (vulp_tans_encode(in, n, enc[0], vulp_tans_bound(n), &len[0]) != VULP_OK) return 1;
    if (vulp_lz_encode(in, n, 6, enc[1], vulp_lz_bound(n), &len[1]) != VULP_OK) return 1;
    ncm = n < CM_FUZZ ? n : CM_FUZZ;
    enc[2] = (uint8_t *)malloc(vulp_cm_bound(ncm));
    if (!enc[2] || vulp_cm_encode(in, ncm, CM_BITS, enc[2], vulp_cm_bound(ncm), &len[2]) != VULP_OK) return 1;
    nst = n < STL_FUZZ ? n : STL_FUZZ;
    enc[3] = (uint8_t *)malloc(nst * 2 + 4096);
    if (!enc[3] || vulp_stl_encode(in, nst, 0, stl_prefix(nst), stl_count(nst), enc[3], nst * 2 + 4096, &len[3]) != VULP_OK) return 1;
    nob = n < OBJ_FUZZ ? n : OBJ_FUZZ;
    enc[4] = (uint8_t *)malloc(nob * 2 + 4096); len[4] = 0;
    if (!enc[4]) return 1;
    if (vulp_obj_encode(in, nob, n && in[0] == '<', enc[4], nob * 2 + 4096, &len[4]) != VULP_OK)
        len[4] = 0;                            /* refused (it holds bytes 1 or 2): fuzz an empty payload */
    nms = n < MESH_FUZZ ? n : MESH_FUZZ; nlay = mesh_layout(nms, lay);
    enc[5] = (uint8_t *)malloc(nms * 2 + 4096); rest = (uint8_t *)malloc(nms + 1); len[5] = 0;
    if (!enc[5] || !rest || vulp_mesh_encode(in, nms, lay, nlay, enc[5], nms * 2 + 4096, &len[5], rest, &nrest) != VULP_OK) return 1;
    rng_state = seed * 0x9E3779B97F4A7C15ULL + 1;
    for (it = 0; it < iters; it++) {
        int k = (it & 15) == 15 ? 2 : (it & 15) == 7 ? 5 : (it & 7) == 6 ? 3 : (it & 7) == 5 ? 4 : (int)(it & 1);   /* tANS / vulp-lz alternately, and the others */
        size_t ref_n = k == 2 ? ncm : k == 3 ? nst : k == 4 ? nob : k == 5 ? nms : n, elen = len[k], mlen = elen, j, flips, outn = ref_n;
        uint32_t how = rnd() % 4;
        int rc;
        mut = (uint8_t *)malloc(elen + 1);
        if (!mut) return 1;
        memcpy(mut, enc[k], elen);
        if (how == 0 && elen) mlen = rnd() % elen;                               /* truncate */
        else if (how == 3) outn = ref_n ? rnd() % (ref_n + 1) : 0;               /* wrong expected size */
        else {
            flips = 1 + rnd() % 8;                                               /* flip / set bytes */
            for (j = 0; j < flips && elen; j++) {
                i = rnd() % elen;
                if (how == 1) mut[i] ^= (uint8_t)(1u << (rnd() % 8)); else mut[i] = (uint8_t)rnd();
            }
        }
        if (k == 5) {                          /* half of these get a damaged layout instead */
            uint8_t l2[512];
            memcpy(l2, lay, sizeof l2);
            if (nlay && rnd() % 2) { l2[rnd() % nlay] = (uint8_t)rnd(); memcpy(mut, enc[k], elen); mlen = elen; }
            rc = vulp_mesh_decode(mut, mlen, l2, nlay, rest, nrest, out, outn);
        } else rc = k == 4 ? vulp_obj_decode(mut, mlen, out, outn)
           : k == 3 ? vulp_stl_decode(mut, mlen, how == 3 ? (int)(rnd() % 6) : 0, stl_prefix(outn), stl_count(outn), out, outn)
           : k == 2 ? vulp_cm_decode(mut, mlen, CM_BITS, out, outn)
           : k ? vulp_lz_decode(mut, mlen, out, outn) : vulp_tans_decode(mut, mlen, out, outn);
        if (rc != VULP_OK) refused++;
        else if (outn == ref_n && !memcmp(out, in, ref_n)) same++;
        else differ++;
        if ((it & 15) == 13) {                 /* any bytes can be deflated; too small a buffer must be refused */
            size_t zcap = rnd() % (n + 1), zn = mlen < OBJ_FUZZ ? mlen : OBJ_FUZZ, zlen = 0;
            if (vulp_deflate(mut, zn, ZIPS[rnd() % sizeof ZIPS], out, zcap, &zlen) == VULP_OK && zlen > zcap) return 1;
        }
        free(mut);
    }
    /* "differ" is not a format failure by itself: VFA2 checks every decoded chunk against its CRC32 */
    printf("fuzz %s: %ld cases (tANS + vulp-lz + vulp-cm + vulp-stl + vulp-obj + vulp-mesh), refused %ld, identical %ld, decoded-but-different %ld\n", path, iters, refused, same, differ);
    free(in); free(enc[0]); free(enc[1]); free(enc[2]); free(enc[3]); free(enc[4]); free(enc[5]); free(rest); free(out);
    return 0;
}

int main(int argc, char **argv)
{
    int i, rc = 0;
    if (argc >= 3 && !strcmp(argv[1], "digest")) {
        for (i = 2; i < argc; i++) rc |= digest(argv[i]);
        return rc;
    }
    if (argc == 5 && !strcmp(argv[1], "fuzz")) return fuzz(argv[2], atol(argv[3]), strtoul(argv[4], NULL, 10));
    fprintf(stderr, "usage: vulpcli digest FILE... | vulpcli fuzz FILE N SEED\n");
    return 2;
}
