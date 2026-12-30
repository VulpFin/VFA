/* Copyright (C) 2025 TG11  -  AGPL-3.0-or-later (see LICENSE)
 *
 * Deflate again: given the data from a zip member, write the same compressed bytes that the program that made the zip
 * wrote. Compressed data hides what is in it from every other coder, so vulp-3mf (vfa2.py) stores the data and the
 * method, and the reader calls this. Integer arithmetic only (vulp.h).
 *
 * Two compressors are followed, decision by decision. Neither is copied or linked, because the bytes must never change:
 *   zlib 1.2 / 1.3 (Jean-loup Gailly, Mark Adler), levels 1..9, default strategy, 32 KiB window, memory level 8 or 9
 *   miniz 2.1 (Rich Geldreich), levels 2..10: the copy in PrusaSlicer, Bambu Studio and OrcaSlicer
 * The writer keeps a method only if it gives back the very bytes, so a case where this differs from the original costs
 * size, never correctness. Such cases: input that reached zlib in pieces with a flush between them, and a stored block
 * that starts more than a window back.
 *
 * method: high four bits 0 zlib with memory level 8, 1 the same with 9, 2 miniz; low four bits the level.
 */
#include <stdlib.h>
#include <string.h>
#include "vulp.h"

#define WSIZE 32768u
#define WMASK (WSIZE - 1)
#define MAXMATCH 258u
#define ZDIST (WSIZE - 262u)        /* zlib looks back this far */
#define ZTOOFAR 4096u               /* zlib drops matches of 3 bytes from further away */
#define MZ_CODES 65536u             /* miniz: size of its buffer of codes */
#define NLEN 288
#define NDST 32
#define NCL 19

static const uint16_t LBASE[29] = {3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
static const uint8_t LEXT[29] = {0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
static const uint16_t DBASE[30] = {1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,
                                   12289,16385,24577};
static const uint8_t DEXT[30] = {0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};
static const uint8_t CLORDER[NCL] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
static const uint8_t CLEXT[NCL] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2,3,7};
static const struct { uint16_t good, lazy, nice, chain; } ZCONF[10] = {{0,0,0,0}, {4,4,8,4}, {4,5,16,8}, {4,6,32,32},
    {4,4,16,16}, {8,16,32,32}, {8,16,128,128}, {8,32,128,256}, {32,128,258,1024}, {32,258,258,4096}};
static const uint16_t MZPROBES[11] = {0, 1, 6, 32, 16, 32, 128, 256, 512, 768, 1500};

typedef struct {
    const uint8_t *in; size_t n;
    uint8_t *out; const uint8_t *want; size_t o, cap; int bad;      /* want: compare with these bytes, do not store */
    uint64_t bits; int nbits;
    uint8_t lsym[256], dsym[512];                                   /* length - 3 -> code - 257; distance -> code */
    uint32_t *sym, ns, smax;                                        /* length << 16 | distance or literal */
    uint32_t *head, *prev; uint32_t hmask; int hshift;
    uint16_t lf[NLEN], df[NDST], cf[NCL];                           /* counts, code lengths, codes */
    uint8_t ll[NLEN], dl[NDST], cl[NCL];
    uint16_t lc[NLEN], dc[NDST], cc[NCL];
    int32_t opt, stat;                                              /* zlib: bits with these codes, with the fixed ones */
} D;

static void put(D *d, uint32_t v, int k)
{
    d->bits |= (uint64_t)v << d->nbits; d->nbits += k;
    while (d->nbits >= 8) {
        if (d->o >= d->cap || (d->want && d->want[d->o] != (uint8_t)d->bits)) { d->bad = 1; d->bits = 0; d->nbits = 0; return; }
        if (d->out) d->out[d->o] = (uint8_t)d->bits;
        d->o++; d->bits >>= 8; d->nbits -= 8;
    }
}
static void align(D *d) { if (d->nbits) put(d, 0, 8 - d->nbits); }

static uint32_t dcode(const D *d, uint32_t dist) { return dist <= 256 ? d->dsym[dist - 1] : d->dsym[256 + ((dist - 1) >> 7)]; }

static void sym(D *d, uint32_t len, uint32_t v)                     /* len 0: the literal v, else a match v bytes back */
{
    d->sym[d->ns++] = len << 16 | v;
    if (!len) d->lf[v]++;
    else { d->lf[257 + d->lsym[len - 3]]++; d->df[dcode(d, v)]++; }
}

static void codes(const uint8_t *len, int n, uint16_t *c)           /* canonical codes, first bit lowest */
{
    uint32_t cnt[17] = {0}, next[17], k = 0;
    int i, b;
    for (i = 0; i < n; i++) cnt[len[i]]++;
    cnt[0] = 0;
    for (i = 1; i < 17; i++) next[i] = k = (k + cnt[i - 1]) << 1;
    for (i = 0; i < n; i++) {
        uint32_t v = 0, x;
        if (!len[i]) { c[i] = 0; continue; }
        for (x = next[len[i]]++, b = 0; b < len[i]; b++, x >>= 1) v = v << 1 | (x & 1);
        c[i] = (uint16_t)v;
    }
}

static int fixedlen(int i) { return i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8; }

static void fixed(D *d)
{
    int i;
    for (i = 0; i < NLEN; i++) d->ll[i] = (uint8_t)fixedlen(i);
    memset(d->dl, 5, NDST);
    codes(d->ll, NLEN, d->lc); codes(d->dl, NDST, d->dc);
}

static void symbols(D *d)                                           /* the block's symbols and its end */
{
    uint32_t i;
    for (i = 0; i < d->ns && !d->bad; i++) {
        uint32_t len = d->sym[i] >> 16, v = d->sym[i] & 65535, c;
        if (!len) { put(d, d->lc[v], d->ll[v]); continue; }
        c = d->lsym[len - 3];
        put(d, d->lc[257 + c], d->ll[257 + c]); put(d, len - LBASE[c], LEXT[c]);
        c = dcode(d, v);
        put(d, d->dc[c], d->dl[c]); put(d, v - DBASE[c], DEXT[c]);
    }
    put(d, d->lc[256], d->ll[256]);
}

static void stored(D *d, size_t from, size_t len)                   /* the rest of a stored block, after its 3 bits */
{
    size_t i;
    align(d); put(d, (uint32_t)len & 65535, 16); put(d, ~(uint32_t)len & 65535, 16);
    for (i = 0; i < len && !d->bad; i++) put(d, d->in[from + i], 8);
}

static void block_new(D *d)
{
    memset(d->lf, 0, sizeof d->lf); memset(d->df, 0, sizeof d->df);
    d->lf[256] = 1; d->ns = 0;
}

/* ---- zlib */

typedef struct { uint32_t f[2 * NLEN + 1]; uint16_t dad[2 * NLEN + 1]; uint8_t len[2 * NLEN + 1], depth[2 * NLEN + 1]; int heap[2 * NLEN + 1], n, max; } Tree;

static void down(Tree *t, int k)
{
    int v = t->heap[k], j;
#define LESS(a, b) (t->f[a] < t->f[b] || (t->f[a] == t->f[b] && t->depth[a] <= t->depth[b]))
    for (j = k * 2; j <= t->n; j *= 2) {
        if (j < t->n && LESS(t->heap[j + 1], t->heap[j])) j++;
        if (LESS(v, t->heap[j])) break;
        t->heap[k] = t->heap[j]; k = j;
    }
    t->heap[k] = v;
}

/* Code lengths for the counts f, at most `most`. extra bits from symbol `base` on, fix: fixed code lengths (0: letters,
 * 5: distances, -1: none). Returns the last symbol in use. */
static int zlengths(D *d, const uint16_t *f, uint8_t *len, int elems, int most, const uint8_t *extra, int base, int fix)
{
    Tree t;
    int i, h, m, node = elems, last = -1, over = 0, cnt[17] = {0};
    const int size = 2 * 286 + 1;
    t.n = 0; t.max = size;
    for (i = 0; i < elems; i++) {
        t.f[i] = f[i]; t.len[i] = 0; t.depth[i] = 0;
        if (f[i]) t.heap[++t.n] = last = i;
    }
    while (t.n < 2) {
        i = t.heap[++t.n] = last < 2 ? ++last : 0;
        t.f[i] = 1; d->opt--;
        if (fix >= 0) d->stat -= fix ? fix : fixedlen(i);
    }
    for (i = t.n / 2; i >= 1; i--) down(&t, i);
    do {
        i = t.heap[1]; t.heap[1] = t.heap[t.n--]; down(&t, 1); m = t.heap[1];
        t.heap[--t.max] = i; t.heap[--t.max] = m;
        t.f[node] = t.f[i] + t.f[m]; t.depth[node] = (uint8_t)((t.depth[i] >= t.depth[m] ? t.depth[i] : t.depth[m]) + 1);
        t.dad[i] = t.dad[m] = (uint16_t)node;
        t.heap[1] = node++; down(&t, 1);
    } while (t.n >= 2);
    t.heap[--t.max] = t.heap[1];
    t.len[t.heap[t.max]] = 0;
    for (h = t.max + 1; h < size; h++) {
        int s = t.heap[h], b = t.len[t.dad[s]] + 1, x;
        if (b > most) { b = most; over++; }
        t.len[s] = (uint8_t)b;
        if (s > last || s >= elems) continue;
        cnt[b]++; x = s >= base ? extra[s - base] : 0;
        d->opt += (int32_t)t.f[s] * (b + x);
        if (fix >= 0) d->stat += (int32_t)t.f[s] * ((fix ? fix : fixedlen(s)) + x);
    }
    if (over > 0) {
        do {
            for (i = most - 1; !cnt[i]; ) i--;
            cnt[i]--; cnt[i + 1] += 2; cnt[most]--; over -= 2;
        } while (over > 0);
        for (i = most; i; i--) for (m = cnt[i]; m; ) {
            int s = t.heap[--h];
            if (s > last || s >= elems) continue;
            d->opt += (i - t.len[s]) * (int32_t)t.f[s]; t.len[s] = (uint8_t)i; m--;
        }
    }
    for (i = 0; i < elems; i++) len[i] = t.len[i];
    return last;
}

static void zrun(D *d, int c, int send, uint32_t extra)
{
    if (!send) d->cf[c]++;
    else { put(d, d->cc[c], d->cl[c]); put(d, extra, CLEXT[c]); }
}

static void zruns(D *d, const uint8_t *len, int last, int send)     /* zlib's scan_tree and send_tree */
{
    int i, prev = -1, next = len[0], count = 0, most = next ? 7 : 138, least = next ? 4 : 3;
    for (i = 0; i <= last; i++) {
        int cur = next;
        next = i < last ? len[i + 1] : -1;
        if (++count < most && cur == next) continue;
        if (count < least) while (count--) zrun(d, cur, send, 0);
        else if (cur) { if (cur != prev) { zrun(d, cur, send, 0); count--; } zrun(d, 16, send, (uint32_t)count - 3); }
        else if (count <= 10) zrun(d, 17, send, (uint32_t)count - 3);
        else zrun(d, 18, send, (uint32_t)count - 11);
        count = 0; prev = cur; most = !next ? 138 : cur == next ? 6 : 7; least = !next || cur == next ? 3 : 4;
    }
}

static void zblock(D *d, size_t from, size_t to, int final)
{
    int l, s, c, i;
    size_t opt, stat;
    d->opt = d->stat = 0;
    l = zlengths(d, d->lf, d->ll, 286, 15, LEXT, 257, 0);
    s = zlengths(d, d->df, d->dl, 30, 15, DEXT, 0, 5);
    memset(d->cf, 0, sizeof d->cf);
    zruns(d, d->ll, l, 0); zruns(d, d->dl, s, 0);
    zlengths(d, d->cf, d->cl, NCL, 7, CLEXT, 0, -1);
    for (c = NCL - 1; c >= 3 && !d->cl[CLORDER[c]]; ) c--;
    d->opt += 3 * (c + 1) + 14;
    opt = (size_t)(d->opt + 10) >> 3; stat = (size_t)(d->stat + 10) >> 3;
    if (stat <= opt) opt = stat;
    if (to - from + 4 <= opt) { put(d, (uint32_t)final, 3); stored(d, from, to - from); }
    else if (stat == opt) { put(d, 2 + (uint32_t)final, 3); fixed(d); symbols(d); }
    else {
        put(d, 4 + (uint32_t)final, 3);
        codes(d->ll, 286, d->lc); codes(d->dl, 30, d->dc); codes(d->cl, NCL, d->cc);
        put(d, (uint32_t)l - 256, 5); put(d, (uint32_t)s, 5); put(d, (uint32_t)c - 3, 4);
        for (i = 0; i <= c; i++) put(d, d->cl[CLORDER[i]], 3);
        zruns(d, d->ll, l, 1); zruns(d, d->dl, s, 1);
        symbols(d);
    }
    if (final) align(d);
    block_new(d);
}

static uint32_t zinsert(D *d, uint32_t s)                           /* returns the last string with this hash */
{
    const uint8_t *p = d->in + s;
    uint32_t h = (((uint32_t)p[0] << (2 * d->hshift)) ^ ((uint32_t)p[1] << d->hshift) ^ p[2]) & d->hmask, m = d->head[h];
    d->prev[s & WMASK] = m; d->head[h] = s;
    return m;
}

static uint32_t zmatch(const D *d, uint32_t s, uint32_t m, uint32_t best, int level, uint32_t *at)
{
    uint32_t chain = ZCONF[level].chain, nice = ZCONF[level].nice, left = (uint32_t)(d->n - s), limit = s > ZDIST ? s - ZDIST : 0, most;
    const uint8_t *p = d->in + s;
    if (best >= ZCONF[level].good) chain >>= 2;
    if (nice > left) nice = left;
    most = left < MAXMATCH ? left : MAXMATCH;
    if (best >= most) return most;
    do {
        const uint8_t *q = d->in + m;
        uint32_t k = 0;
        if (q[best] != p[best] || q[best - 1] != p[best - 1]) continue;
        while (k < most && p[k] == q[k]) k++;
        if (k > best) { *at = m; best = k; if (k >= nice) break; }
    } while ((m = d->prev[m & WMASK]) > limit && --chain);
    return best;
}

static void zdeflate(D *d, int level)
{
    uint32_t n = (uint32_t)d->n, s = 0, from = 0, len = 2, at = 0, m, i;
    int waiting = 0;
    block_new(d);
    if (level <= 3) while (s < n && !d->bad) {                      /* deflate_fast */
        m = n - s >= 3 ? zinsert(d, s) : 0; len = 2;
        if (m && s - m <= ZDIST) len = zmatch(d, s, m, 2, level, &at);
        if (len >= 3) {
            sym(d, len, s - at);
            if (len <= ZCONF[level].lazy && n - s - len >= 3) for (i = 1; i < len; i++) zinsert(d, s + i);
            s += len;
        } else sym(d, 0, d->in[s++]);
        if (d->ns == d->smax) { zblock(d, from, s, 0); from = s; }
    }
    else while (s < n && !d->bad) {                                 /* deflate_slow */
        uint32_t plen = len, pat = at;
        m = n - s >= 3 ? zinsert(d, s) : 0; len = 2;
        if (m && plen < ZCONF[level].lazy && s - m <= ZDIST) {
            len = zmatch(d, s, m, plen, level, &at);
            if (len == 3 && s - at > ZTOOFAR) len = 2;
        }
        if (plen >= 3 && len <= plen) {
            sym(d, plen, s - 1 - pat);
            for (i = 1; i < plen - 1; i++) if (s + i + 3 <= n) zinsert(d, s + i);
            s += plen - 1; waiting = 0; len = 2;
            if (d->ns == d->smax) { zblock(d, from, s, 0); from = s; }
        } else {
            if (waiting) {
                sym(d, 0, d->in[s - 1]);
                if (d->ns == d->smax) { zblock(d, from, s, 0); from = s; }
            }
            waiting = 1; s++;
        }
    }
    if (waiting) sym(d, 0, d->in[s - 1]);
    if (!d->bad) zblock(d, from, s, 1);
}

/* ---- miniz */

static void mlengths(const uint16_t *f, uint8_t *len, int elems, int most)
{
    struct { uint16_t k, s; } a[NLEN], x;
    int i, j, n = 0, root = 0, leaf = 2, next, avail = 1, used = 0, depth = 0, cnt[34] = {0};
    uint32_t total = 0;
    memset(len, 0, (size_t)elems);
    for (i = 0; i < elems; i++) if (f[i]) {                         /* sorted by count, then symbol */
        x.k = f[i]; x.s = (uint16_t)i;
        for (j = n++; j > 0 && a[j - 1].k > x.k; j--) a[j] = a[j - 1];
        a[j] = x;
    }
    if (!n) return;
    if (n == 1) a[0].k = 1;
    else {                                                          /* Moffat and Katajainen, in place */
        a[0].k = (uint16_t)(a[0].k + a[1].k);
        for (next = 1; next < n - 1; next++) {
            if (leaf >= n || a[root].k < a[leaf].k) { a[next].k = a[root].k; a[root++].k = (uint16_t)next; } else a[next].k = a[leaf++].k;
            if (leaf >= n || (root < next && a[root].k < a[leaf].k)) { a[next].k = (uint16_t)(a[next].k + a[root].k); a[root++].k = (uint16_t)next; }
            else a[next].k = (uint16_t)(a[next].k + a[leaf++].k);
        }
        a[n - 2].k = 0;
        for (next = n - 3; next >= 0; next--) a[next].k = (uint16_t)(a[a[next].k].k + 1);
        root = n - 2; next = n - 1;
        while (avail > 0) {
            while (root >= 0 && a[root].k == depth) { used++; root--; }
            while (avail > used) { a[next--].k = (uint16_t)depth; avail--; }
            avail = 2 * used; depth++; used = 0;
        }
    }
    for (i = 0; i < n; i++) cnt[a[i].k < 33 ? a[i].k : 33]++;
    if (n > 1) {
        for (i = most + 1; i < 34; i++) cnt[most] += cnt[i];
        for (i = most; i > 0; i--) total += (uint32_t)cnt[i] << (most - i);
        for (; total > 1u << most; total--) {
            cnt[most]--;
            for (i = most - 1; i > 0; i--) if (cnt[i]) { cnt[i]--; cnt[i + 1] += 2; break; }
        }
    }
    for (i = 1, j = n; i <= most; i++) for (next = cnt[i]; next > 0 && j > 0; next--) len[a[--j].s] = (uint8_t)i;
}

static void mheader(D *d)                                           /* a block with codes of its own */
{
    uint8_t all[NLEN + NDST], run[NLEN + NDST], ext[NLEN + NDST];
    int l, s, c, i, n = 0, nr = 0, z = 0, rep = 0, prev = 255;
    mlengths(d->lf, d->ll, NLEN, 15); mlengths(d->df, d->dl, NDST, 15);
    codes(d->ll, NLEN, d->lc); codes(d->dl, NDST, d->dc);
    for (l = 286; l > 257 && !d->ll[l - 1]; ) l--;
    for (s = 30; s > 1 && !d->dl[s - 1]; ) s--;
    for (i = 0; i < l; i++) all[n++] = d->ll[i];
    for (i = 0; i < s; i++) all[n++] = d->dl[i];
    memset(d->cf, 0, sizeof d->cf);
    for (i = 0; i <= n; i++) {
        int c1 = i < n ? all[i] : -1;                               /* -1: the end, write what is left */
        if (rep && (c1 != prev || rep == 6)) {
            if (rep < 3) while (rep) { run[nr] = (uint8_t)prev; ext[nr++] = 0; rep--; }
            else { run[nr] = 16; ext[nr++] = (uint8_t)(rep - 3); rep = 0; }
        }
        if (z && (c1 || z == 138)) {
            if (z < 3) while (z) { run[nr] = 0; ext[nr++] = 0; z--; }
            else { run[nr] = z <= 10 ? 17 : 18; ext[nr++] = (uint8_t)(z - (z <= 10 ? 3 : 11)); z = 0; }
        }
        if (c1 < 0) break;
        if (!c1) z++;
        else if (c1 == prev) rep++;
        else { run[nr] = (uint8_t)c1; ext[nr++] = 0; }
        prev = c1;
    }
    for (i = 0; i < nr; i++) d->cf[run[i]]++;
    mlengths(d->cf, d->cl, NCL, 7); codes(d->cl, NCL, d->cc);
    for (c = NCL; c > 4 && !d->cl[CLORDER[c - 1]]; ) c--;
    put(d, 2, 2); put(d, (uint32_t)l - 257, 5); put(d, (uint32_t)s - 1, 5); put(d, (uint32_t)c - 4, 4);
    for (i = 0; i < c; i++) put(d, d->cl[CLORDER[i]], 3);
    for (i = 0; i < nr; i++) { put(d, d->cc[run[i]], d->cl[run[i]]); put(d, ext[i], CLEXT[run[i]]); }
}

static size_t cost(const D *d)                                      /* bits of the symbols with the codes at hand */
{
    size_t b = d->ll[256];
    int i;
    for (i = 0; i < 256; i++) b += (size_t)d->lf[i] * d->ll[i];
    for (i = 0; i < 29; i++) b += (size_t)d->lf[257 + i] * ((size_t)d->ll[257 + i] + LEXT[i]);
    for (i = 0; i < 30; i++) b += (size_t)d->df[i] * ((size_t)d->dl[i] + DEXT[i]);
    return b;
}

/* total: bytes in the block; now, dict: miniz's position and how far back it can see */
static void mblock(D *d, size_t from, size_t total, size_t now, uint32_t dict, int final)
{
    D save;
    size_t o;
    int nb;
    put(d, (uint32_t)final, 1);
    o = d->o; nb = d->nbits;
    if (total && now - from <= dict) {                              /* would it grow? count with a copy that writes nothing */
        save = *d; save.out = NULL; save.want = NULL; save.cap = (size_t)-1;
        if (total < 48) { put(&save, 1, 2); fixed(&save); } else mheader(&save);
        nb = save.nbits; o = save.o - o + (((size_t)nb + cost(&save)) >> 3);
        if (o + 1 >= total) { put(d, 0, 2); stored(d, from, total); goto end; }
    }
    if (total < 48) { put(d, 1, 2); fixed(d); } else mheader(d);
    symbols(d);
end:
    if (final) align(d);
    block_new(d);
}

static void mdeflate(D *d, int level)
{
    uint32_t n = (uint32_t)d->n, s = 0, from = 0, fill = 0, dict = 0, slen = 0, sat = 0, slit = 0, nc = 1, nf = 8;   /* nc: bytes in miniz's buffer */
    uint16_t *head = (uint16_t *)d->head, *prev = (uint16_t *)d->prev;
    const uint8_t *in = d->in;
    int greedy = level <= 3;
    size_t total = 0;
    block_new(d);
    while (s < n && !d->bad) {
        uint32_t look, len = slen ? slen : 2, at = 0, move = 1, c = s & WMASK, probes = MZPROBES[level], i;
        for (; fill < n && fill - s < MAXMATCH; fill++) if (fill >= 2) {
            i = fill - 2;
            c = (((uint32_t)in[i] << 10) ^ ((uint32_t)in[i + 1] << 5) ^ in[fill]) & 32767;
            prev[i & WMASK] = head[c]; head[c] = (uint16_t)i;
        }
        c = s & WMASK; look = fill - s;
        if (dict > WSIZE - look) dict = WSIZE - look;
        probes = 1 + ((len >= 32 ? probes >> 2 : probes) + 2) / 3;
        if (look > len) for (i = c; ; ) {                           /* tdefl_find_match */
            uint32_t q = 0, back = 0, k;
            int found = 0;
            while (!found) {
                if (--probes == 0) goto matched;
                for (k = 0; k < 3 && !found; k++) {
                    q = prev[i];
                    if (!q || (back = (s - q) & 65535) > dict) goto matched;
                    i = q & WMASK;
                    found = in[s - back + len] == in[s + len] && in[s - back + len - 1] == in[s + len - 1];
                }
            }
            if (!back) break;
            for (k = 0; k < look && in[s + k] == in[s - back + k]; ) k++;
            if (k > len) { at = back; len = k; if (k == look) break; }
        }
    matched:
        if ((len == 3 && at >= 8192) || c == at) at = len = 0;
#define FLAG() (--nf ? 0u : (nf = 8, 1u))
        if (slen) {
            if (len > slen) {
                sym(d, 0, slit); total++; nc += 1; nc += FLAG();
                if (len >= 128) { sym(d, len, at); total += len; nc += 3; nc += FLAG(); slen = 0; move = len; }
                else { slit = in[s]; sat = at; slen = len; }
            } else { sym(d, slen, sat); total += slen; nc += 3; nc += FLAG(); move = slen - 1; slen = 0; }
        } else if (!at) { sym(d, 0, in[s]); total++; nc += 1; nc += FLAG(); }
        else if (greedy || len >= 128) { sym(d, len, at); total += len; nc += 3; nc += FLAG(); move = len; }
        else { slit = in[s]; sat = at; slen = len; }
        s += move; dict = dict + move < WSIZE ? dict + move : WSIZE;
        if (nc > MZ_CODES - 8 || (total > 31 * 1024 && ((nc * 115) >> 7) >= total)) {
            mblock(d, from, total, s, dict, 0);
            from += (uint32_t)total; total = 0; nc = 1; nf = 8;
        }
    }
    if (!d->bad) mblock(d, from, total, s, dict, 1);
}

/* ---- */

static int run(const uint8_t *in, size_t n, int method, uint8_t *out, const uint8_t *want, size_t cap, size_t *out_len)
{
    static const uint8_t none[1] = {0};
    int kind = method >> 4, level = method & 15, rc = VULP_E_NOMEM;
    uint32_t i, k;
    D *d;
    if (n > VULP_ZIP_MAXRAW || method < 0 || kind > 2 || level < (kind == 2 ? 2 : 1) || level > (kind == 2 ? 10 : 9)) return VULP_E_PARAM;
    d = (D *)calloc(1, sizeof(D));
    if (!d) return VULP_E_NOMEM;
    d->in = in ? in : none; d->n = n; d->out = out; d->want = want; d->cap = cap;
    for (k = 0; k < 29; k++) for (i = LBASE[k]; i < LBASE[k] + (1u << LEXT[k]) && i <= MAXMATCH; i++) d->lsym[i - 3] = (uint8_t)k;
    for (k = 0; k < 30; k++) for (i = DBASE[k]; i < DBASE[k] + (1u << DEXT[k]); i++) {
        if (i <= 256) d->dsym[i - 1] = (uint8_t)k; else d->dsym[256 + ((i - 1) >> 7)] = (uint8_t)k;
    }
    d->smax = kind == 2 ? MZ_CODES : (16384u << (kind == 1)) - 1;
    d->hshift = kind == 1 ? 6 : 5; d->hmask = kind == 1 ? 65535 : 32767;
    d->sym = (uint32_t *)malloc(((size_t)d->smax + 1) * 4);
    d->head = (uint32_t *)calloc((size_t)d->hmask + 1, 4); d->prev = (uint32_t *)calloc(WSIZE, 4);
    if (d->sym && d->head && d->prev) {
        if (kind == 2) mdeflate(d, level); else zdeflate(d, level);
        rc = d->bad ? VULP_E_SPACE : VULP_OK;
        *out_len = d->o;
    }
    free(d->sym); free(d->head); free(d->prev); free(d);
    return rc;
}

int vulp_deflate(const uint8_t *in, size_t n, int method, uint8_t *out, size_t cap, size_t *out_len)
{
    return run(in, n, method, out, NULL, cap, out_len);
}

int vulp_deflate_find(const uint8_t *in, size_t n, const uint8_t *want, size_t want_len)
{
    static const uint8_t METHODS[28] = {0x06, 0x26, 0x01, 0x09, 0x19, 0x16, 0x03, 0x05, 0x07, 0x08, 0x04, 0x02, 0x11, 0x12, 0x13, 0x14, 0x15,
                                        0x17, 0x18, 0x29, 0x22, 0x23, 0x24, 0x25, 0x27, 0x28, 0x2a, 0};
    int i;
    for (i = 0; METHODS[i]; i++) {
        size_t len = 0;
        int rc = run(in, n, METHODS[i], NULL, want, want_len, &len);
        if (rc == VULP_OK && len == want_len) return METHODS[i];
        if (rc != VULP_OK && rc != VULP_E_SPACE) return rc;
    }
    return 0;
}
