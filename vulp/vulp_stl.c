/* Copyright (C) 2025 TG11  -  AGPL-3.0-or-later (see LICENSE)
 *
 * vulp-stl (coder 4): binary STL meshes. Integer arithmetic only (vulp.h).
 *
 * A binary STL file is an 84-byte header and then one 50-byte record per triangle: a normal (3 x f32), three corners
 * (3 x 3 x f32) and a u16 attribute. Every corner is written out in full, although a typical corner is shared by six
 * triangles. This coder reads the records as triangles and codes, in this order:
 *   - each corner: is it a new vertex? If not, which earlier one: a short list of guesses (the far ends of open
 *     edges at the corners already known, the corners of the last two triangles), else its number;
 *   - the coordinates of a new vertex: equal to a nearby vertex's, or equal to what followed the same values
 *     earlier, or a difference from a prediction;
 *   - the normal: equal to a nearby or remembered one, or a difference from the normal computed from the corners;
 *   - the attribute: equal to the previous one, or 16 bits.
 * Each of these is a series of yes/no decisions. A decision is predicted by up to six adaptive probabilities, looked
 * up by hashed contexts and combined by a mixer, and coded with the binary arithmetic coder vulp-cm uses.
 *
 * Coordinates are predicted as integers: "decimals" = 0 uses the f32 bit patterns (made monotonic), 3..5 uses
 * round(value * 10^decimals), for exporters that print decimal numbers; a rare value that is not the f32 nearest to
 * such a decimal is corrected in units of its last place. Everything is exact: the output is the input, bit for bit.
 *
 * One routine, mesh(), both encodes and decodes: bit_() codes the bit it is given, or ignores it and returns the
 * decoded one, so the two directions cannot drift apart. vulp_ref.py is a transcription of this file.
 *
 * Bounds: the decoder's memory grows with the vertices and open edges actually decoded, and every list walk stops
 * after WALK steps, so a crafted payload can cost neither more memory nor more time than its triangle count allows.
 */
#include <stdlib.h>
#include <string.h>
#include "vulp.h"

#define NIN 7                       /* mixer inputs: six contexts and a bias */
#define NSETS 3200                  /* mixer weight sets, chosen by the kind of decision */
#define WALK 64                     /* list walks give up after this many steps */
#define NONE 0xFFFFFFFFu
#define ORD_MAX 0x7FFFFFFF
#define DEC_MAX ((int64_t)1 << 40)  /* largest scaled decimal coordinate */
#define P_INIT (1u << 31)

static inline int32_t asr32(int32_t x, int k) { return x >= 0 ? x >> k : ~((~x) >> k); }   /* floor(x / 2^k) */
static inline int64_t asr64(int64_t x, int k) { return x >= 0 ? x >> k : ~((~x) >> k); }
static inline int64_t abs64(int64_t x) { return x < 0 ? -x : x; }
static inline int32_t wclamp(int32_t w) { return w > (1 << 23) ? (1 << 23) : w < -(1 << 23) ? -(1 << 23) : w; }
static int bitlen(uint64_t v) { int n = 0; while (v) { n++; v >>= 1; } return n; }

static const int SQ_T[33] = {1,2,3,6,10,16,27,45,73,120,194,310,488,747,1101,1546,2047,2549,2994,3348,3607,
                             3785,3901,3975,4022,4050,4068,4079,4085,4089,4092,4093,4094};       /* as in vulp_cm.c */
static int squash(int d)
{
    int x, i, w;
    if (d > 2047) d = 2047;
    if (d < -2047) d = -2047;
    x = d + 2048; i = x >> 7; w = x & 127;
    return (SQ_T[i] * (128 - w) + SQ_T[i + 1] * w + 64) >> 7;
}

static inline uint32_t hm(uint32_t a, uint32_t b)
{
    uint32_t h = a * 0x9E3779B1u ^ (b + 0x7F4A7C15u) * 0x85EBCA6Bu;
    h ^= h >> 15; h *= 0x2C1B3C6Du; h ^= h >> 13;
    return h;
}

typedef struct { uint32_t to, from, third; uint32_t onext, oprev, inext, iprev; uint32_t nrm[3]; } Edge;
typedef struct { uint32_t c[3]; } Vec;

typedef struct {
    int enc, bad, dec; int64_t p10;
    /* arithmetic coder */
    uint32_t x1, x2, x; uint8_t *out; const uint8_t *in; size_t ip, cap;
    /* decisions */
    int16_t stretch[4096]; uint32_t dt[1024];
    int tbits, pbits; uint32_t *t; int32_t w[NSETS][NIN]; uint32_t cx[6];
    /* mesh: vertices, and the directed edges still waiting for their other triangle, listed per end */
    Vec *v; uint32_t *eo, *ei, nv, vcap;
    Edge *e; uint32_t ne, ecap, efree;
    uint32_t *hash, hmask;          /* encoder only: vertex lookup */
    /* what followed the same context last time */
    int64_t *seen; Vec *seen_n;
    /* running contexts */
    int lastnb; uint32_t hist, pat, eq[3], kh, pvv[2], nh, attr; int64_t prs[3]; int nbh[3], inexact[3], nb2[3];
    uint32_t p1[3], p2[3]; Vec pn;
} Z;

/* ---- one binary decision: contexts z->cx[0..nc-1], mixer weights ms */

static int bit_(Z *z, int bit, int nc, int ms)
{
    uint32_t *s[6], r, xm;
    int x[NIN], i, p, err;
    int32_t *w = z->w[ms];
    int64_t dot = (int64_t)256 * w[NIN - 1];
    for (i = 0; i < nc; i++) {
        uint32_t h = z->cx[i] * 0x297A2D39u;
        h ^= h >> 16;
        s[i] = &z->t[(h + (uint32_t)i * 0x3C6EF35Fu) >> (32 - z->tbits)];
        x[i] = z->stretch[*s[i] >> 20];
        dot += (int64_t)x[i] * w[i];
    }
    dot = asr64(dot, 16);
    p = squash(dot > 2047 ? 2047 : dot < -2047 ? -2047 : (int)dot);
    if (p < 1) p = 1;
    if (p > 4095) p = 4095;
    r = z->x2 - z->x1; xm = z->x1 + (r >> 12) * (uint32_t)p + (((r & 0xfff) * (uint32_t)p) >> 12);
    if (!z->enc) bit = z->x <= xm;
    if (bit) z->x2 = xm; else z->x1 = xm + 1;
    while (((z->x1 ^ z->x2) & 0xff000000u) == 0) {
        if (z->ip >= z->cap) { z->bad = 1; if (!z->enc) z->x <<= 8; }
        else if (z->enc) z->out[z->ip++] = (uint8_t)(z->x2 >> 24);
        else z->x = (z->x << 8) | z->in[z->ip++];
        z->x1 <<= 8; z->x2 = (z->x2 << 8) | 255;
    }
    err = ((bit << 12) - p) * 6;
    for (i = 0; i < nc; i++) {
        uint32_t v = *s[i], n = v & 1023, q = v >> 10;
        int32_t d = (bit ? (1 << 22) - 1 : 0) - (int32_t)q;
        w[i] = wclamp(w[i] + asr32(x[i] * err + (1 << 13), 14));
        if (d >= 0) q += (uint32_t)(((uint64_t)(uint32_t)d * z->dt[n]) >> 16);
        else        q -= (uint32_t)(((uint64_t)(uint32_t)(-d) * z->dt[n]) >> 16);
        if (n < 255) n++;
        *s[i] = (q << 10) | n;
    }
    w[NIN - 1] = wclamp(w[NIN - 1] + asr32(256 * err + (1 << 13), 14));
    return bit;
}

/* Signed integer: its bit length (0..63, as a 6-level tree), sign, then the bits below the leading one. id is the
 * kind of number, a, b, c describe the situation. |v| < 2^44: a longer one can only come from a corrupt payload. */
static int64_t num(Z *z, int64_t v, uint32_t id, uint32_t a, uint32_t b, uint32_t c)
{
    uint64_t m = (uint64_t)abs64(v), r = 1;
    int nb = z->enc ? bitlen(m) : 0, neg = v < 0, node = 1, i;
    uint32_t *cx = z->cx, k;
    for (i = 5; i >= 0; i--) {
        k = hm(id, (uint32_t)node);
        cx[0] = k; cx[1] = hm(k, a + 1); cx[2] = hm(k, b + 0x1000); cx[3] = hm(k, c + 0x2000);
        cx[4] = hm(hm(k, a), b); cx[5] = hm(cx[4], c);
        node = node * 2 + bit_(z, (nb >> i) & 1, 6, (int)id * 64 + node);
    }
    nb = node & 63;
    if (nb > 44) { z->bad = 1; nb = 0; }
    z->lastnb = nb;
    if (!nb) return 0;
    k = hm(id, 0x5000);
    cx[0] = k; cx[1] = hm(k, (uint32_t)nb); cx[2] = hm(k, a + 1); cx[3] = hm(k, c + 0x2000);
    neg = bit_(z, neg, 4, 2048 + (int)id);
    for (i = nb - 2; i >= 0; i--) {
        int t = nb - 2 - i, bit = (int)((m >> i) & 1);
        cx[0] = k = hm(hm(id, 0x6000 + (uint32_t)nb), (uint32_t)i);
        if (t < 4) {
            cx[1] = hm(k, (uint32_t)r); cx[2] = hm(cx[1], (uint32_t)neg); cx[3] = hm(cx[1], a);
            bit = bit_(z, bit, 4, 2100 + t);
        } else bit = bit_(z, bit, 1, 2110 + (i < 20 ? i : 20));
        r = r * 2 + (uint64_t)bit;
    }
    return neg ? -(int64_t)r : (int64_t)r;
}

/* ---- numbers: f32 bit patterns as integers, without floating point */

static int64_t ord(uint32_t b) { return b >> 31 ? -(int64_t)(b & 0x7fffffff) : (int64_t)b; }     /* monotonic; -0 -> 0 */
static uint32_t unord(int64_t o) { return o < 0 ? 0x80000000u | (uint32_t)-o : (uint32_t)o; }

/* the f32 nearest to k / 10^dec (ties to even); |k| <= DEC_MAX */
static uint32_t dec_to_f32(const Z *z, int64_t k)
{
    uint32_t s = k < 0 ? 0x80000000u : 0;
    uint64_t a = (uint64_t)abs64(k), q, r, rem, half;
    int e = 0, sh;
    if (!a) return 0;
    while (a < (uint64_t)1 << 62) { a <<= 1; e--; }
    q = a / (uint64_t)z->p10; r = a % (uint64_t)z->p10;
    sh = bitlen(q) - 24; rem = q & (((uint64_t)1 << sh) - 1); half = (uint64_t)1 << (sh - 1); q >>= sh;
    if (rem > half || (rem == half && (r || (q & 1)))) q++;
    if (q >> 24) { q >>= 1; sh++; }
    return s | (uint32_t)(e + sh + 23 + 127) << 23 | ((uint32_t)q & 0x7fffff);
}

/* round(value * 10^dec), limited to +-DEC_MAX (also for infinities and NaNs) */
static int64_t f32_to_dec(const Z *z, uint32_t b)
{
    int e = (int)((b >> 23) & 255) - 150;
    int64_t m = (int64_t)((b & 0x7fffff) | 0x800000) * z->p10;
    if (!(b & 0x7f800000)) return 0;
    if (e >= 0) m = e > 20 ? DEC_MAX : m << e;
    else m = e < -62 ? 0 : (m + ((int64_t)1 << (-e - 1))) >> -e;
    if (m > DEC_MAX) m = DEC_MAX;
    return b >> 31 ? -m : m;
}

/* value * 2^k, rounded towards zero and limited to about 2^61 */
static int64_t f32_to_fix(uint32_t b, int k)
{
    int e = (int)((b >> 23) & 255) - 150 + k;
    int64_t m = (b & 0x7fffff) | 0x800000;
    if (!(b & 0x7f800000)) return 0;
    if (e >= 0) m = e > 36 ? (int64_t)1 << 61 : m << e;
    else m = e < -40 ? 0 : m >> -e;
    return b >> 31 ? -m : m;
}

/* the f32 nearest to v / 2^40; |v| < 2^42 */
static uint32_t fix_to_f32(int64_t v)
{
    uint32_t s = v < 0 ? 0x80000000u : 0;
    uint64_t a = (uint64_t)abs64(v);
    int sh;
    if (!a) return 0;
    sh = bitlen(a) - 24;
    if (sh > 0) { a = (a + ((uint64_t)1 << (sh - 1))) >> sh; if (a >> 24) { a >>= 1; sh++; } }
    else a <<= -sh;
    return s | (uint32_t)(sh + 23 - 40 + 127) << 23 | ((uint32_t)a & 0x7fffff);
}

static uint64_t isqrt64(uint64_t v)
{
    uint64_t r = 0, b = (uint64_t)1 << 62;
    while (b > v) b >>= 2;
    while (b) { if (v >= r + b) { v -= r + b; r = (r >> 1) + b; } else r >>= 1; b >>= 2; }
    return r;
}

/* unit normal of the triangle in 2^-40 units (fx) and as f32 (out); zero for a degenerate triangle */
static void normal(const Vec *p, Vec *out, int64_t *fx)
{
    int mx = 0, i, k, kk, s;
    int64_t u[3], v[3], n[3], mg = 0;
    uint64_t len;
    for (k = 0; k < 3; k++) for (i = 0; i < 3; i++) { int e = (int)((p[k].c[i] >> 23) & 255); if (e > mx) mx = e; }
    kk = 154 - mx;                                      /* the largest coordinate gets 28 bits: products fit in 60 */
    for (i = 0; i < 3; i++) {
        int64_t o = f32_to_fix(p[0].c[i], kk);
        u[i] = f32_to_fix(p[1].c[i], kk) - o; v[i] = f32_to_fix(p[2].c[i], kk) - o;
    }
    for (i = 0; i < 3; i++) {
        int j = (i + 1) % 3, l = (i + 2) % 3;
        n[i] = u[j] * v[l] - u[l] * v[j];
        if (abs64(n[i]) > mg) mg = abs64(n[i]);
    }
    if (!mg) { memset(out, 0, sizeof *out); fx[0] = fx[1] = fx[2] = 0; return; }
    s = bitlen((uint64_t)mg) - 30;                      /* scale the largest component to 30 bits */
    for (i = 0; i < 3; i++) n[i] = s > 0 ? asr64(n[i], s) : n[i] * ((int64_t)1 << -s);
    len = isqrt64((uint64_t)(n[0] * n[0] + n[1] * n[1] + n[2] * n[2]) << 2);         /* twice the length */
    for (i = 0; i < 3; i++) {                           /* n * 2^41 / len, as two divisions that fit in 64 bits */
        uint64_t a = (uint64_t)abs64(n[i]) << 32, q = a / len;
        q = (q << 9) + ((a % len) << 9) / len;
        fx[i] = n[i] < 0 ? -(int64_t)q : (int64_t)q;
        out->c[i] = fix_to_f32(fx[i]);
    }
}

/* ---- mesh bookkeeping */

static uint32_t vhash(const Vec *v) { return hm(hm(v->c[0], v->c[1]), v->c[2]); }

static uint32_t vfind(const Z *z, const Vec *v)
{
    uint32_t h = vhash(v) & z->hmask;
    for (; z->hash[h] != NONE; h = (h + 1) & z->hmask) if (!memcmp(&z->v[z->hash[h]], v, sizeof *v)) return z->hash[h];
    return NONE;
}

static void hput(Z *z, uint32_t i)
{
    uint32_t h = vhash(&z->v[i]) & z->hmask;
    while (z->hash[h] != NONE) h = (h + 1) & z->hmask;
    z->hash[h] = i;
}

static int vadd(Z *z, const Vec *v)
{
    if (z->nv == z->vcap) {
        uint32_t nc = z->vcap * 2, i;
        void *q;
        q = realloc(z->v, (size_t)nc * sizeof(Vec));
        if (!q) return VULP_E_NOMEM;
        z->v = (Vec *)q;
        q = realloc(z->eo, (size_t)nc * 4);
        if (!q) return VULP_E_NOMEM;
        z->eo = (uint32_t *)q;
        q = realloc(z->ei, (size_t)nc * 4);
        if (!q) return VULP_E_NOMEM;
        z->ei = (uint32_t *)q;
        z->vcap = nc;
        if (z->enc) {
            q = realloc(z->hash, (size_t)nc * 8);
            if (!q) return VULP_E_NOMEM;
            z->hash = (uint32_t *)q; z->hmask = nc * 2 - 1;
            memset(z->hash, 255, (size_t)nc * 8);
            for (i = 0; i < z->nv; i++) hput(z, i);
        }
    }
    z->v[z->nv] = *v; z->eo[z->nv] = z->ei[z->nv] = NONE;
    if (z->enc) hput(z, z->nv);
    z->nv++;
    return VULP_OK;
}

static uint32_t efind(const Z *z, uint32_t from, uint32_t to)     /* newest open edge from -> to */
{
    uint32_t i = z->eo[from];
    int n;
    for (n = 0; i != NONE && n < WALK; n++, i = z->e[i].onext) if (z->e[i].to == to) return i;
    return NONE;
}

static void eclose(Z *z, uint32_t i)
{
    Edge *d = &z->e[i];
    if (d->oprev != NONE) z->e[d->oprev].onext = d->onext; else z->eo[d->from] = d->onext;
    if (d->onext != NONE) z->e[d->onext].oprev = d->oprev;
    if (d->iprev != NONE) z->e[d->iprev].inext = d->inext; else z->ei[d->to] = d->inext;
    if (d->inext != NONE) z->e[d->inext].iprev = d->iprev;
    d->onext = z->efree; z->efree = i;
}

static int eopen(Z *z, uint32_t from, uint32_t to, uint32_t third, const Vec *nrm)
{
    uint32_t i = z->efree;
    Edge *d;
    if (i != NONE) z->efree = z->e[i].onext;
    else {
        if (z->ne == z->ecap) {
            Edge *q = (Edge *)realloc(z->e, (size_t)z->ecap * 2 * sizeof(Edge));
            if (!q) return VULP_E_NOMEM;
            z->e = q; z->ecap *= 2;
        }
        i = z->ne++;
    }
    d = &z->e[i];
    d->from = from; d->to = to; d->third = third; memcpy(d->nrm, nrm->c, 12);
    d->oprev = d->iprev = NONE; d->onext = z->eo[from]; d->inext = z->ei[to];
    if (d->onext != NONE) z->e[d->onext].oprev = i;
    if (d->inext != NONE) z->e[d->inext].iprev = i;
    z->eo[from] = i; z->ei[to] = i;
    return VULP_OK;
}

/* ---- the parts of a triangle */

typedef struct { uint32_t id[16]; int typ[16], n; } Cand;

static void cand(const Z *z, Cand *c, uint32_t id, int typ)
{
    int i;
    if (id >= z->nv || c->n >= 14) return;
    for (i = 0; i < c->n; i++) if (c->id[i] == id) return;
    c->id[c->n] = id; c->typ[c->n++] = typ;
}

static int64_t coord(const Z *z, uint32_t v, int i) { return z->dec ? f32_to_dec(z, z->v[v].c[i]) : ord(z->v[v].c[i]); }

/* coordinates of a new vertex: corner j of a triangle whose earlier corners are id[0..j-1] */
static void vertex(Z *z, int j, const uint32_t *id, int first, Vec *vv)
{
    int64_t limit = z->dec ? DEC_MAX : ORD_MAX;
    uint32_t A = j ? id[j - 1] : z->nv ? z->p1[2] : NONE, B = j == 2 ? id[0] : first ? NONE : z->p1[1], C = NONE;
    uint32_t pc = 0, *cx = z->cx;
    int i, k, kind;
    if (j == 2) { uint32_t e = efind(z, id[1], id[0]); if (e != NONE) C = z->e[e].third; }   /* across the edge */
    kind = j == 2 ? (C != NONE ? 1 : 0) : 2;
    for (i = 0; i < 3; i++) {
        int64_t a, b, p, x = 0, val = 0, alt[3], cv[3];
        uint32_t h1, h2, h3, o;
        int hit = 0;
        a = A != NONE ? coord(z, A, i) : 0;
        b = B != NONE ? coord(z, B, i) : a;
        alt[0] = a; alt[1] = b; alt[2] = C != NONE ? coord(z, C, i) : z->nv ? coord(z, z->nv - 1, i) : b;
        p = C != NONE ? asr64((a + b - alt[2]) * 3 + asr64(a + b, 1), 2)       /* parallelogram, damped */
                      : j == 2 ? asr64(a + b, 1) : a;
        if (z->enc) val = z->dec ? f32_to_dec(z, vv->c[i]) : ord(vv->c[i]);
        for (k = 0; k < 3 && !hit; k++) {                                      /* same as a neighbour's? */
            uint32_t h = hm(hm(7, (uint32_t)k), (uint32_t)j);
            if ((k > 0 && alt[k] == alt[0]) || (k > 1 && alt[k] == alt[1])) continue;
            cx[0] = hm(h, (uint32_t)i); cx[1] = hm(h, z->eq[i] & 0xff); cx[2] = hm(cx[0], pc);
            cx[3] = hm(hm(h, z->eq[i] & 15), pc);
            hit = bit_(z, val == alt[k], 4, 3100 + k * 3 + i);
            if (hit) { x = alt[k]; pc = pc * 4 + (uint32_t)k + 1; z->eq[i] = z->eq[i] << 2 | (uint32_t)(k + 1); }
        }
        if (!hit) { pc = pc * 4; z->eq[i] <<= 2; }
        /* what followed the last two values; what step followed the last three steps; what followed this neighbour */
        h1 = hm(hm((uint32_t)i, z->pvv[0]), z->pvv[1]) >> (32 - z->pbits);
        h2 = (hm(hm(hm((uint32_t)i, (uint32_t)z->prs[0]), (uint32_t)z->prs[1]), (uint32_t)z->prs[2]) >> (32 - z->pbits))
             + (1u << z->pbits);
        h3 = (hm(hm((uint32_t)i, (uint32_t)a), 7) >> (32 - z->pbits)) + (2u << z->pbits);
        if (!hit) {
            cv[0] = z->seen[h1]; cv[1] = a + z->seen[h2]; cv[2] = z->seen[h3];
            for (k = 0; k < 3 && !hit; k++) {
                uint32_t h = hm(17, (uint32_t)k);
                if ((k > 0 && cv[k] == cv[0]) || (k > 1 && cv[k] == cv[1])) continue;
                cx[0] = hm(h, (uint32_t)i); cx[1] = hm(h, z->kh & 0xff); cx[2] = hm(cx[0], z->kh & 0xfff);
                cx[3] = hm(hm(h, pc), z->kh & 15);
                hit = bit_(z, val == cv[k], 4, 3150 + k * 3 + i);
                if (hit) { x = cv[k]; z->kh = z->kh << 2 | (uint32_t)(k + 1); }
            }
            if (!hit) {
                z->kh <<= 2;
                x = p + num(z, val - p, (uint32_t)(8 + kind * 3 + i), (uint32_t)z->nbh[i], i ? (uint32_t)z->nbh[i - 1] : 64, C != NONE);
                z->nbh[i] = z->lastnb;
            }
        }
        if (x > limit || x < -limit) { z->bad = 1; x = 0; }
        z->seen[h1] = x; z->seen[h2] = x - a; z->seen[h3] = x;
        z->pvv[1] = z->pvv[0]; z->pvv[0] = (uint32_t)x;
        z->prs[2] = z->prs[1]; z->prs[1] = z->prs[0]; z->prs[0] = x - a;
        if (z->dec) {                                                          /* not the f32 nearest to a decimal? */
            int64_t f = ord(dec_to_f32(z, x)), d = z->enc ? ord(vv->c[i]) - f : 0;
            int no;
            cx[0] = hm(9, (uint32_t)i); cx[1] = hm(cx[0], (uint32_t)z->inexact[i]); cx[2] = hm(9, (uint32_t)hit + 77);
            cx[3] = hm(cx[0], hm((uint32_t)x, 5));
            no = bit_(z, d != 0, 4, 3120);
            z->inexact[i] = (z->inexact[i] * 2 + no) & 255;
            if (no) d = num(z, d, 20, (uint32_t)i, 0, 0);
            x = no ? f + d : f;
            if (x > ORD_MAX || x < -ORD_MAX) { z->bad = 1; x = 0; }
        }
        o = unord(x);
        if (!o) { cx[0] = hm(11, (uint32_t)i); o = (uint32_t)bit_(z, (int)(vv->c[i] >> 31), 1, 3121) << 31; }    /* -0 */
        vv->c[i] = o;
    }
}

/* nn: the triangle's normal; vv its corners; near: normals of the triangles across its edges */
static void normal_code(Z *z, Vec *nn, const Vec *vv, const Vec *near, int nnear)
{
    Vec c[8], g;
    int64_t fx[3];
    uint32_t g1, g2, *cx = z->cx;
    int nc = 0, k, i, hit = 0;
    normal(vv, &g, fx);
    g1 = hm(vhash(&z->pn), 1) >> (32 - z->pbits);
    g2 = (hm(vhash(&g), 2) >> (32 - z->pbits)) + (1u << z->pbits);
    for (k = 0; k < 4 + nnear; k++) {
        const Vec *q = k == 0 ? &z->pn : k == 1 ? &g : k < 2 + nnear ? &near[k - 2] : &z->seen_n[k == 2 + nnear ? g2 : g1];
        for (i = 0; i < nc && memcmp(&c[i], q, sizeof *q); i++) { }
        if (i == nc) c[nc++] = *q;
    }
    for (k = 0; k < nc && !hit; k++) {
        int close = 0;                                  /* how far the guess is from the computed normal */
        for (i = 0; i < 3; i++) {
            int l = bitlen((uint64_t)abs64(f32_to_fix(c[k].c[i], 40) - fx[i]));
            if (l > 41) l = 41;
            if (l > close) close = l;
        }
        cx[0] = hm(13, (uint32_t)k); cx[1] = hm(cx[0], z->nh & 0xff); cx[2] = hm(cx[0], (uint32_t)close);
        cx[3] = hm(cx[2], z->nh & 15);
        hit = bit_(z, !memcmp(&c[k], nn, sizeof *nn), 4, 3130 + k);
        if (hit) { *nn = c[k]; z->nh = z->nh << 3 | (uint32_t)((k + 1) & 7); }
    }
    if (!hit) {     /* the two smaller components against the computed ones, the largest from the unit length */
        int big = 0, o[3], sc = 64;
        z->nh <<= 3;
        for (i = 1; i < 3; i++) if (abs64(fx[i]) > abs64(fx[big])) big = i;
        o[0] = (big + 1) % 3; o[1] = (big + 2) % 3; o[2] = big;
        for (k = 0; k < 3; k++) {                       /* size of the shortest side: how far rounding moves the normal */
            int64_t m = 0;
            int l;
            for (i = 0; i < 3; i++) { int64_t d = abs64(ord(vv[k].c[i]) - ord(vv[(k + 1) % 3].c[i])); if (d > m) m = d; }
            l = bitlen((uint64_t)m);
            if (l < sc) sc = l;
        }
        for (k = 0; k < 3; k++) {
            int64_t pd = fx[o[k]], r;
            uint32_t pf, f;
            int ex;
            if (k == 2) {
                int64_t a = f32_to_fix(nn->c[o[0]], 30), b = f32_to_fix(nn->c[o[1]], 30), one = (int64_t)1 << 60;
                if (abs64(a) <= (1 << 30) && abs64(b) <= (1 << 30) && a * a + b * b < one) {
                    pd = (int64_t)(isqrt64((uint64_t)(one - a * a - b * b) << 2) << 9);
                    if (fx[big] < 0) pd = -pd;
                }
            }
            pf = fix_to_f32(pd); ex = (int)((pf >> 23) & 255);
            r = ord(pf) + num(z, ord(nn->c[o[k]]) - ord(pf), 24 + (uint32_t)k, k < 2 ? (uint32_t)sc : (uint32_t)z->nb2[2],
                              k ? (uint32_t)z->nb2[k - 1] : (uint32_t)z->nb2[0] + 64, ex > 104 ? (uint32_t)ex - 104 : 0);
            z->nb2[k] = z->lastnb;
            if (r > ORD_MAX || r < -ORD_MAX) { z->bad = 1; r = 0; }
            f = unord(r);
            if (!f) { cx[0] = hm(12, (uint32_t)k); f = (uint32_t)bit_(z, (int)(nn->c[o[k]] >> 31), 1, 3122) << 31; }
            nn->c[o[k]] = f;
        }
    }
    z->seen_n[g1] = z->seen_n[g2] = z->pn = *nn;
}

/* one byte outside the triangles (file header, leftovers), after the bytes b1 and b2 */
static int byte_(Z *z, int c, int b1, int b2)
{
    int node = 1, i;
    for (i = 7; i >= 0; i--) {
        z->cx[0] = hm(21, (uint32_t)node); z->cx[1] = hm(z->cx[0], (uint32_t)b1); z->cx[2] = hm(z->cx[1], (uint32_t)b2);
        node = node * 2 + bit_(z, (c >> i) & 1, 3, 3142 + (i == 7));
    }
    return node & 255;
}

static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void wr32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }

static int mesh(Z *z, const uint8_t *src, uint8_t *dst, uint32_t nt)
{
    uint32_t t, *cx = z->cx;
    int i, j, rc;
    for (t = 0; t < nt; t++) {
        const uint8_t *q = src ? src + (size_t)50 * t : NULL;
        uint32_t id[3], a = 0;
        Vec vv[3], nn, near[3];
        int nnear = 0, closed[3];
        memset(vv, 0, sizeof vv); memset(&nn, 0, sizeof nn);
        if (q) {
            for (i = 0; i < 3; i++) nn.c[i] = rd32(q + 4 * i);
            for (j = 0; j < 3; j++) for (i = 0; i < 3; i++) vv[j].c[i] = rd32(q + 12 + 12 * j + 4 * i);
            a = (uint32_t)q[48] | (uint32_t)q[49] << 8;
        }
        for (j = 0; j < 3; j++) {
            Cand c;
            uint32_t want = NONE, got = NONE, e, h;
            int isnew, m;
            c.n = 0;
            if (z->enc) want = vfind(z, &vv[j]);
            if (j == 1) for (e = z->ei[id[0]], i = 0; e != NONE && i < 4; i++, e = z->e[e].inext) cand(z, &c, z->e[e].from, i);
            if (j == 2) {
                for (e = z->eo[id[0]], i = 0; e != NONE && i < 4; i++, e = z->e[e].onext) cand(z, &c, z->e[e].to, i);
                for (e = z->ei[id[1]], i = 0; e != NONE && i < 4; i++, e = z->e[e].inext) cand(z, &c, z->e[e].from, 4 + i);
            }
            if (t) {
                for (i = 0; i < 3; i++) cand(z, &c, z->p1[i], 8 + i);
                if (j) cand(z, &c, id[j - 1] + 1, 11);
                cand(z, &c, z->p1[j] + 1, 12);
                if (t > 1) for (i = 0; i < 3; i++) cand(z, &c, z->p2[i], 13 + i);
            }
            for (i = m = 0; i < c.n; i++)
                if (!(j && c.id[i] == id[0]) && !(j == 2 && c.id[i] == id[1])) { c.id[m] = c.id[i]; c.typ[m++] = c.typ[i]; }
            c.n = m;
            h = hm((uint32_t)j, 1);
            cx[0] = h; cx[1] = hm(h, z->hist & 0xfff); cx[2] = hm(h, z->hist & 0xffffff);
            cx[3] = hm(h, c.n ? (uint32_t)c.typ[0] : 99); cx[4] = hm(cx[3], z->pat & 0xffff); cx[3] = hm(cx[3], z->hist & 63);
            cx[5] = hm(hm(h, (uint32_t)c.n), z->pat);
            isnew = bit_(z, want == NONE, 6, 3000 + j);
            z->hist = z->hist << 1 | (uint32_t)isnew;
            if (isnew) {
                z->pat = z->pat << 4 | 14;
                vertex(z, j, id, t == 0, &vv[j]);
                if (z->bad) return VULP_E_CORRUPT;
                got = z->nv;
                if ((rc = vadd(z, &vv[j])) != VULP_OK) return rc;
            } else {
                for (i = 0; i < c.n && got == NONE; i++) {
                    h = hm(hm((uint32_t)j, 2), (uint32_t)c.typ[i]);
                    cx[0] = h; cx[1] = hm(h, (uint32_t)i); cx[2] = hm(h, z->pat & 0xff); cx[3] = hm(cx[1], z->pat & 0xfff);
                    cx[4] = hm(cx[1], z->pat); cx[5] = hm(cx[1], z->hist & 0x1ff);
                    if (bit_(z, c.id[i] == want, 6, 3010 + j * 16 + c.typ[i])) { got = c.id[i]; z->pat = z->pat << 4 | (uint32_t)c.typ[i]; }
                }
                if (got == NONE) {
                    int64_t from = j ? id[j - 1] : z->p1[0], d;
                    z->pat = z->pat << 4 | 15;
                    d = from + num(z, (int64_t)want - from, 1 + (uint32_t)j, (uint32_t)z->lastnb, z->pat & 0xff, 0);
                    if (z->bad || d < 0 || d >= (int64_t)z->nv) return VULP_E_CORRUPT;
                    got = (uint32_t)d;
                }
                vv[j] = z->v[got];
            }
            id[j] = got;
        }
        for (j = 0; j < 3; j++) {                       /* close the open edges this triangle completes */
            uint32_t e = efind(z, id[(j + 1) % 3], id[j]);
            closed[j] = e != NONE;
            if (closed[j]) { memcpy(near[nnear++].c, z->e[e].nrm, 12); eclose(z, e); }
        }
        normal_code(z, &nn, vv, near, nnear);
        for (j = 0; j < 3; j++)                         /* and open the others */
            if (!closed[j] && (rc = eopen(z, id[j], id[(j + 1) % 3], id[(j + 2) % 3], &nn)) != VULP_OK) return rc;
        cx[0] = 14;
        if (bit_(z, a == z->attr, 1, 3140)) a = z->attr;
        else {
            int node = 1;
            for (i = 15; i >= 0; i--) { cx[0] = hm(15, (uint32_t)node); node = node * 2 + bit_(z, (int)((a >> i) & 1), 1, 3141); }
            a = (uint32_t)node & 0xffff;
        }
        z->attr = a;
        memcpy(z->p2, z->p1, sizeof z->p1); memcpy(z->p1, id, sizeof id);
        if (z->bad) return z->enc ? VULP_E_SPACE : VULP_E_CORRUPT;
        if (dst) {
            uint8_t *d = dst + (size_t)50 * t;
            for (i = 0; i < 3; i++) wr32(d + 4 * i, nn.c[i]);
            for (j = 0; j < 3; j++) for (i = 0; i < 3; i++) wr32(d + 12 + 12 * j + 4 * i, vv[j].c[i]);
            d[48] = (uint8_t)a; d[49] = (uint8_t)(a >> 8);
        }
    }
    return VULP_OK;
}

/* ---- set-up, header and leftovers */

static void z_free(Z *z)
{
    if (!z) return;
    free(z->t); free(z->v); free(z->eo); free(z->ei); free(z->e); free(z->hash); free(z->seen); free(z->seen_n); free(z);
}

static Z *z_new(int enc, int dec, uint32_t nt)
{
    Z *z = (Z *)calloc(1, sizeof(Z));
    int i, j, pi = 0, b = bitlen(nt) + 2;
    if (!z) return NULL;
    z->enc = enc; z->dec = dec; z->p10 = 1;
    for (i = 0; i < dec; i++) z->p10 *= 10;
    for (i = -2047; i <= 2047; i++) {                   /* stretch = inverse of squash */
        int v = squash(i);
        for (j = pi; j <= v; j++) z->stretch[j] = (int16_t)i;
        pi = v + 1;
    }
    for (j = pi; j < 4096; j++) z->stretch[j] = 2047;
    for (i = 0; i < 1024; i++) z->dt[i] = 131072u / (2u * (uint32_t)i + 3u);
    for (i = 0; i < NSETS; i++) for (j = 0; j < NIN - 1; j++) z->w[i][j] = 20000;
    z->tbits = b < 14 ? 14 : b > 22 ? 22 : b; z->pbits = z->tbits - 2;          /* tables follow the mesh size */
    z->vcap = 1024; z->ecap = 1024; z->efree = NONE; z->x2 = 0xffffffffu;
    z->t = (uint32_t *)malloc((size_t)4 << z->tbits);
    z->v = (Vec *)malloc(z->vcap * sizeof(Vec)); z->eo = (uint32_t *)malloc(z->vcap * 4); z->ei = (uint32_t *)malloc(z->vcap * 4);
    z->e = (Edge *)malloc(z->ecap * sizeof(Edge));
    z->seen = (int64_t *)calloc((size_t)3 << z->pbits, sizeof(int64_t)); z->seen_n = (Vec *)calloc((size_t)2 << z->pbits, sizeof(Vec));
    if (enc) { z->hash = (uint32_t *)malloc((size_t)z->vcap * 8); z->hmask = z->vcap * 2 - 1; }
    if (!z->t || !z->v || !z->eo || !z->ei || !z->e || !z->seen || !z->seen_n || (enc && !z->hash)) { z_free(z); return NULL; }
    if (enc) memset(z->hash, 255, (size_t)z->vcap * 8);
    for (i = 0; i < 1 << z->tbits; i++) z->t[i] = P_INIT;
    return z;
}

static int stl_args(size_t n, int dec, size_t prefix, size_t nt)
{
    return dec >= 0 && dec <= VULP_STL_MAXDEC && n <= VULP_STL_MAXRAW && prefix <= n && nt <= (n - prefix) / 50;
}

/* the bytes before and after the triangles; the previous two bytes are part of the context */
static void plain(Z *z, const uint8_t *src, uint8_t *dst, size_t n)
{
    size_t i;
    int b1 = 0, b2 = 0;
    for (i = 0; i < n && !z->bad; i++) {
        int c = byte_(z, src ? src[i] : 0, b1, b2);
        if (dst) dst[i] = (uint8_t)c;
        b2 = b1; b1 = c;
    }
}

int vulp_stl_encode(const uint8_t *in, size_t n, int dec, size_t prefix, size_t nt, uint8_t *out, size_t cap, size_t *out_len)
{
    Z *z;
    int rc, k;
    if (!stl_args(n, dec, prefix, nt)) return VULP_E_PARAM;
    z = z_new(1, dec, (uint32_t)nt);
    if (!z) return VULP_E_NOMEM;
    z->out = out; z->cap = cap;
    plain(z, in, NULL, prefix);
    rc = mesh(z, in + prefix, NULL, (uint32_t)nt);
    if (rc == VULP_OK) plain(z, in + prefix + 50 * nt, NULL, n - prefix - 50 * nt);
    for (k = 0; k < 4; k++) {
        if (z->ip >= cap) { z->bad = 1; break; }
        out[z->ip++] = (uint8_t)(z->x1 >> 24); z->x1 <<= 8;
    }
    if (rc != VULP_E_NOMEM && z->bad) rc = VULP_E_SPACE;
    *out_len = z->ip;
    z_free(z);
    return rc;
}

int vulp_stl_decode(const uint8_t *in, size_t in_len, int dec, size_t prefix, size_t nt, uint8_t *out, size_t n)
{
    Z *z;
    int rc, k;
    if (!stl_args(n, dec, prefix, nt)) return VULP_E_PARAM;
    if (in_len < 4) return VULP_E_CORRUPT;
    z = z_new(0, dec, (uint32_t)nt);
    if (!z) return VULP_E_NOMEM;
    z->in = in; z->cap = in_len;
    for (k = 0; k < 4; k++) z->x = (z->x << 8) | in[z->ip++];
    plain(z, NULL, out, prefix);
    rc = z->bad ? VULP_E_CORRUPT : mesh(z, NULL, out + prefix, (uint32_t)nt);
    if (rc == VULP_OK) plain(z, NULL, out + prefix + 50 * nt, n - prefix - 50 * nt);
    if (rc == VULP_OK && (z->bad || z->ip != in_len)) rc = VULP_E_CORRUPT;      /* every payload byte is accounted for */
    z_free(z);
    return rc;
}

/* Encoder only: do these 50-byte records look like triangles, and which "decimals" suits them? -1: not triangles.
 * Samples about 3000 records. Corners must be finite, and attributes mostly repeat (text in 50-byte steps does not). */
int vulp_stl_probe(const uint8_t *rec, size_t nt)
{
    Z *z;
    size_t step = 1 + nt / 3000, t, all = 0, same = 0, total = 0, ok;
    int d, i, best = 0;
    for (t = 0; t < nt; t += step) {
        const uint8_t *q = rec + 50 * t;
        total++;
        if (t && (q[48] != q[-2] || q[49] != q[-1])) continue;
        same++;
        for (i = 0; i < 9 && ((rd32(q + 12 + 4 * i) >> 23) & 255) < 200; i++) { }
        all += i == 9;
    }
    if (!nt || same * 2 < total || all * 20 < same * 19) return -1;
    z = (Z *)calloc(1, sizeof(Z));
    if (!z) return -1;
    for (d = 3; d <= VULP_STL_MAXDEC && !best; d++) {
        z->p10 = d == 3 ? 1000 : d == 4 ? 10000 : 100000; ok = 0;
        for (t = 0; t < nt; t += step)
            for (i = 0; i < 9; i++) { uint32_t b = rd32(rec + 50 * t + 12 + 4 * i); ok += dec_to_f32(z, f32_to_dec(z, b)) == b; }
        if (ok * 10 > total * 9 * 6) best = d;
    }
    free(z);
    return best;
}
