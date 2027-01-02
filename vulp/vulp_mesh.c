/* Copyright (C) 2025 TG11  -  AGPL-3.0-or-later (see LICENSE)
 *
 * vulp-mesh (coder 7): binary files that hold number arrays, such as PLY models. Integer arithmetic only (vulp.h).
 *
 * The caller describes the file (the "image") with a layout: where each array is, how its rows are spaced, the type of
 * its numbers and what they mean, and which arrays form a mesh. This coder needs no knowledge of the file format. All
 * bytes that the layout does not name are the rest, which the caller compresses in its own way. See VFA2.md for the
 * layout. The payload is one arithmetic-coded stream that holds, for each group of the layout:
 *   a table: its rows, predicted from the three rows before;
 *   a mesh:  1. the number of corners of each face, where that is not given;
 *            2. the faces. Each corner names a point the way vulp-stl does (new, or one of a short list of guesses, or
 *               a number), then which of the vertices at that point it is. The position of a new point follows at once,
 *               predicted from the corners already known;
 *            3. the positions of vertices that no face uses, in file order;
 *            4. each further array with a row per vertex, in the order in which the vertices were first used. Normals
 *               are predicted from the finished shape, others from the same neighbours as the position;
 *            5. each array with a row per corner.
 *
 * Vertices with equal positions are one "point" with several numbers.
 *
 * Numbers are read from the image and written straight to it, so neither side keeps a second copy. load() turns the
 * stored bits into an integer that grows with the number: a float gives its bit pattern, made monotonic. Predictions
 * of floats add and subtract the numbers themselves, in fixed point with a common exponent (fix, unfix).
 *
 * As in vulp_stl.c, one set of routines both encodes and decodes: bit_() codes the bit it is given, or ignores it and
 * returns the decoded one. vulp_ref.py has a transcription of the decoder.
 *
 * Bounds: every row of the layout is checked against the image, and no byte may be named twice, so the number of rows
 * is limited by the image before anything is allocated for them; take() limits all memory; the number of open edges is
 * limited, and every list walk stops after WALK steps.
 */
#include <stdlib.h>
#include <string.h>
#include "vulp.h"

#define NIN 7                       /* mixer inputs: six contexts and a bias */
#define MAXID 64                    /* kinds of integers */
#define NROLES 10
#define NPICK 5                     /* kinds of numbers that pick() codes */
#define S_SGN (MAXID * 64)          /* mixer weight sets, chosen by the kind of decision */
#define S_TOP (S_SGN + MAXID)
#define S_LOW (S_TOP + 4)
#define S_ROLE (S_LOW + 64)
#define S_PICK (S_ROLE + NROLES * 150)
#define S_FACE (S_PICK + NPICK * 72)
#define NSETS (S_FACE + 64)
#define WALK 64
#define PROBES 4096                 /* encoder: give up when this many vertices share one hash */
#define NONE 0xFFFFFFFFu
#define P_INIT (1u << 31)
#define MAXC 255                    /* corners of a face */
#define MAXNC 64                    /* numbers per row */
#define ONE30 ((int64_t)1 << 30)
#define ONE59 ((int64_t)1 << 59)
#define UNSET (-100000)

enum { F32, F64, I8, U8, I16, U16, I32, U32, I64 };         /* number types */
static const uint8_t SIZE[9] = {4, 8, 1, 1, 2, 2, 4, 4, 8};
enum { GEN, POS, NRM, UV, COL, TAN, BIN, TRK, EDG, QUA };        /* what an array means (see VFA2.md): numbers of any kind, positions, ... */

static inline int64_t asr64(int64_t x, int k) { return x >= 0 ? x >> k : ~((~x) >> k); }   /* floor(x / 2^k) */
static inline int32_t asr32(int32_t x, int k) { return x >= 0 ? x >> k : ~((~x) >> k); }
static inline int64_t abs64(int64_t x) { return x < 0 ? (int64_t)(0 - (uint64_t)x) : x; }        /* INT64_MIN stays as it is */
static inline int32_t wclamp(int32_t w) { return w > (1 << 23) ? (1 << 23) : w < -(1 << 23) ? -(1 << 23) : w; }
static int bitlen(uint64_t v) { int n = 0; while (v >> 8) { n += 8; v >>= 8; } while (v) { n++; v >>= 1; } return n; }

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
static inline uint32_t h64(int64_t v) { return hm((uint32_t)(uint64_t)v, (uint32_t)((uint64_t)v >> 32)); }


typedef struct {                    /* one array of the layout */
    int role, ty, be, nc, mb, f32, ixd;  /* mb: mantissa bits, 0 for integers; f32: every F64 is exactly an F32 */
    uint32_t n, per; size_t off, step, size;        /* rows come in runs of per, step bytes apart; size of a row */
    uint32_t eq[8], kh, rh, pc, fmask; int64_t pv[2], ps[3], score[8]; int sg, fine, ts[8][5];
    int er[8], le[8], nz[8];        /* how far off predictions were (a bit length, in er 16 times that); signs of zeros */
} Attr;
typedef struct { uint32_t nf, arity; int ty, be, cnt, inv; size_t off, gap; } Seg;
                                    /* faces: a count of cnt bytes, then the vertex numbers, then gap other bytes */
typedef struct { uint32_t to, from, third, onext, oprev, inext, iprev, cor, rto, rfrom; } Edge;
typedef struct { Attr *a; const Attr *i; int corner; } Src;         /* an array that is done: a row per vertex, or per corner (by i, if there) */

typedef struct {
    int enc, bad, nomem; size_t n;
    /* arithmetic coder and decisions */
    uint32_t x1, x2, x; uint8_t *out; const uint8_t *in; size_t ip, cap;
    int16_t stretch[4096]; uint32_t dt[1024];
    int tbits, pbits; uint32_t *t; int32_t w[NSETS][NIN]; uint32_t cx[6]; int lastnb;
    int64_t *seen; uint32_t *fol;
    /* the image and its layout */
    uint8_t *im, *used; const uint8_t *lay; size_t nlay, lp, next;
    size_t room;                    /* memory that may still be allocated */
    /* the mesh at hand */
    uint32_t nv, nf, nc, np;        /* vertices, faces, corners; points so far */
    uint8_t *ar; uint32_t *ix, *twin, *ref, *order, nord;   /* corners per face; vertex of each corner; corner across its edge */
    uint8_t *cj, *cn;               /* each corner's place in its face, and the face's number of corners */
    uint32_t *c2r, *r2c, *prev, *eo, *ei;       /* point -> newest vertex, vertex -> point, vertex -> the one before it there */
    uint32_t *canon, *seenc;        /* encoder: vertex -> first equal one -> point */
    Edge *e; uint32_t ne, ecap, emax, efree;
    uint32_t p1[3], p2[3], nfaces, lastr, hist, pat, maxr, ah[NPICK];
} Z;

static void *take(Z *z, size_t count, size_t size, int fill)        /* zeroed or all ones; limited by z->room */
{
    void *p = NULL;
    if (count <= z->room / size) p = malloc(count * size + 1);
    if (!p) { z->bad = 1; if (count <= z->room / size) z->nomem = 1; return NULL; }
    z->room -= count * size;
    memset(p, fill, count * size);
    return p;
}

/* ---- decisions, as in vulp_stl.c */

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

/* Signed integer: bit length (0..63), sign, then the bits below the leading one. id: the kind of number, below MAXID */
static int64_t num(Z *z, int64_t v, uint32_t id, uint32_t a, uint32_t b, uint32_t c)
{
    uint64_t m = v < 0 ? 0 - (uint64_t)v : (uint64_t)v, r = 1;
    int nb = z->enc ? bitlen(m) : 0, neg = v < 0, node = 1, i;
    uint32_t *cx = z->cx, k;
    if (nb > 63) { z->bad = 1; nb = 0; }
    for (i = 5; i >= 0; i--) {
        k = hm(id, (uint32_t)node);
        cx[0] = k; cx[1] = hm(k, a + 1); cx[2] = hm(k, b + 0x1000); cx[3] = hm(k, c + 0x2000);
        cx[4] = hm(hm(k, a), b); cx[5] = hm(cx[4], c);
        node = node * 2 + bit_(z, (nb >> i) & 1, 6, (int)id * 64 + node);
    }
    nb = node & 63;
    z->lastnb = nb;
    if (!nb) return 0;
    k = hm(id, 0x5000);
    cx[0] = k; cx[1] = hm(k, (uint32_t)nb); cx[2] = hm(k, a + 1); cx[3] = hm(k, c + 0x2000);
    neg = bit_(z, neg, 4, S_SGN + (int)id);
    for (i = nb - 2; i >= 0; i--) {
        int t = nb - 2 - i, bit = (int)((m >> i) & 1);
        cx[0] = k = hm(hm(id, 0x6000 + (uint32_t)nb), (uint32_t)i);
        if (t < 4) {
            cx[1] = hm(k, (uint32_t)r); cx[2] = hm(cx[1], (uint32_t)neg); cx[3] = hm(cx[1], a);
            bit = bit_(z, bit, 4, S_TOP + t);
        } else bit = bit_(z, bit, 1, S_LOW + i);
        r = r * 2 + (uint64_t)bit;
    }
    return neg ? -(int64_t)r : (int64_t)r;
}

static int64_t sub(int64_t a, int64_t b)                    /* a - b and a + b, modulo 2^64 */
{
    uint64_t d = (uint64_t)a - (uint64_t)b;
    return d >> 63 ? -(int64_t)(~d) - 1 : (int64_t)d;
}
static int64_t add(int64_t a, int64_t b) { return sub(a, sub(0, b)); }

/* ---- numbers in the image */

static size_t at(const Attr *a, uint32_t r) { return a->off + (size_t)(r / a->per) * a->step + (size_t)(r % a->per) * a->size; }

static uint64_t rd(const uint8_t *p, int size, int be)
{
    uint64_t v = 0;
    int i;
    for (i = 0; i < size; i++) v |= (uint64_t)p[be ? size - 1 - i : i] << (8 * i);
    return v;
}
static void wr(uint8_t *p, int size, int be, uint64_t v)
{
    int i;
    for (i = 0; i < size; i++) p[be ? size - 1 - i : i] = (uint8_t)(v >> (8 * i));
}

static int narrow(uint64_t b, uint32_t *o)                  /* the F32 that is exactly this F64, if there is one (not below 2^-126) */
{
    int e = (int)(b >> 52 & 2047) - 1023 + 127;
    uint32_t s = (uint32_t)(b >> 63) << 31;
    *o = s;
    if (!(b << 1)) return 1;
    *o = s | (uint32_t)e << 23 | (uint32_t)(b >> 29 & 0x7fffff);
    return e > 0 && e < 255 && !(b & 0x1fffffff);
}
static uint64_t widen(uint32_t b)
{
    uint64_t s = (uint64_t)(b >> 31) << 63;
    if (!(b & 0x7f800000)) return s;
    return s | (uint64_t)((b >> 23 & 255) + 896) << 52 | (uint64_t)(b & 0x7fffff) << 29;
}

static int64_t load(const Z *z, const Attr *a, size_t p)    /* -0 gives 0 */
{
    uint64_t v = rd(z->im + p, SIZE[a->ty], a->be);
    uint32_t f;
    switch (a->ty) {
    case F64:
        if (!a->f32) return v >> 63 ? -(int64_t)(v & INT64_MAX) : (int64_t)v;
        narrow(v, &f); v = f;                               /* fall through */
    case F32: return v >> 31 ? -(int64_t)(v & 0x7fffffff) : (int64_t)v;
    case I8: return (int64_t)(v ^ 0x80) - 0x80;
    case I16: return (int64_t)(v ^ 0x8000) - 0x8000;
    case I32: return (int64_t)(v ^ 0x80000000u) - 0x80000000ll;
    case I64: return sub((int64_t)(v & INT64_MAX), v >> 63 ? INT64_MIN : 0);
    default: return (int64_t)v;
    }
}

static void store(Z *z, const Attr *a, size_t p, int64_t x, int neg0)
{
    uint64_t v = (uint64_t)x;
    if (a->mb) {
        int top = a->mb == 52 ? 63 : 31;
        v = (x < 0 ? 0 - v : v) | (uint64_t)(x < 0 || neg0) << top;
        if (a->f32) v = widen((uint32_t)v);
    }
    wr(z->im + p, SIZE[a->ty], a->be, v);
}

static int expo(const Attr *a, int64_t x) { int e = a->mb ? (int)(abs64(x) >> a->mb) : 0; return e ? e : 1; }

/* x in fixed point: 2^59 stands for the exponent E, which is at least that of x. Integers stay as they are. */
static int64_t fix(const Attr *a, int64_t x, int E)
{
    int64_t m = abs64(x), f;
    int e, sh;
    if (!a->mb) return x;
    e = (int)(m >> a->mb); f = m & (((int64_t)1 << a->mb) - 1);
    if (e) f |= (int64_t)1 << a->mb; else e = 1;
    sh = 59 - a->mb - (E - e);
    f = sh >= 0 ? f * ((int64_t)1 << sh) : sh < -62 ? 0 : f >> -sh;
    return x < 0 ? -f : f;
}

static int64_t unfix(const Attr *a, int64_t v, int E)       /* and back, rounded */
{
    uint64_t m = (uint64_t)abs64(v), lim = a->mb == 52 ? 0x7fefffffffffffffull : 0x7f7fffff;
    int bl = bitlen(m), sh = bl - a->mb - 1, e = E + bl - 60;
    if (!a->mb) return v;
    if (!m) return 0;
    if (e < 1) { sh += 1 - e; e = 1; }
    if (sh > 62) return 0;
    m = sh > 0 ? (m + ((uint64_t)1 << (sh - 1))) >> sh : m << -sh;
    m += (uint64_t)(e - 1) << a->mb;
    if (m > lim) m = lim;
    return v < 0 ? -(int64_t)m : (int64_t)m;
}

static int64_t scale1(const Attr *a) { return a->ty == I8 ? 127 : a->ty == U8 ? 255 : a->ty == I16 ? 32767 : 65535; }

static int64_t to30(const Attr *a, int64_t x)               /* part of a direction, in units of 2^-30; at most 2^34 */
{
    int E = (a->mb == 52 ? 1023 : 127) + 29;
    int64_t lim = (int64_t)1 << 34;
    if (!a->mb) { x = abs64(x) > 65535 ? 0 : x; return x * ONE30 / scale1(a); }
    if (expo(a, x) > E - 26) return x < 0 ? -lim : lim;
    return fix(a, x, E);
}
static int64_t from30(const Attr *a, int64_t v)
{
    if (!a->mb) return asr64(v * scale1(a) + (1 << 29), 30);
    return unfix(a, v, (a->mb == 52 ? 1023 : 127) + 29);
}

/* Directions in units of 2^-59, for 64-bit numbers */
static int bias(const Attr *a) { return a->mb == 52 ? 1023 : 127; }
static int64_t to59(const Attr *a, int64_t x) { return !a->mb ? to30(a, x) * (1 << 29) : expo(a, x) > bias(a) ? 0 : fix(a, x, bias(a)); }

typedef struct { uint64_t hi, lo; } Big;                    /* a 128-bit number, two's complement */
static Big bigadd(Big s, int64_t a, int64_t b, int minus)   /* s + a * b, or s - a * b */
{
    uint64_t x = (uint64_t)abs64(a), y = (uint64_t)abs64(b), x0 = x & NONE, x1 = x >> 32, y0 = y & NONE, y1 = y >> 32, m = x0 * y0, k = x1 * y0 + (m >> 32), l = x0 * y1 + (k & NONE), lo, hi;
    lo = l << 32 | (m & NONE); hi = x1 * y1 + (k >> 32) + (l >> 32);
    if (((a < 0) != (b < 0)) != (minus != 0)) { lo = 0 - lo; hi = ~hi + !lo; }
    s.lo += lo; s.hi += hi + (s.lo < lo);
    return s;
}
static int64_t rest59(int64_t u, int64_t v)                 /* sqrt(1 - u^2 - v^2), or 0 */
{
    Big s = {(uint64_t)1 << 54, 0};
    uint64_t r = 0, q;
    int i;
    s = bigadd(bigadd(s, u, u, 1), v, v, 1);
    if (s.hi >> 63) return 0;
    for (i = 59; i >= 0; i--) {                             /* r^2 <= s; s holds what is left */
        Big d;
        q = r + ((uint64_t)1 << i) / 2;                     /* (r + 2^i)^2 - r^2 = 2^(i+1) (r + 2^(i-1)) */
        if (i == 0) { d.hi = r >> 63; d.lo = 2 * r + 1; }
        else { d.lo = q << (i + 1); d.hi = q >> (63 - i); }
        if (s.hi > d.hi || (s.hi == d.hi && s.lo >= d.lo)) { s.hi -= d.hi + (s.lo < d.lo); s.lo -= d.lo; r += (uint64_t)1 << i; }
    }
    return (int64_t)r;
}
static void cross59(const int64_t *a, const int64_t *b, int64_t *o)
{
    int k;
    for (k = 0; k < 3; k++) {
        int x = (k + 1) % 3, y = (k + 2) % 3;
        Big s = {0, (uint64_t)1 << 58};
        s = bigadd(bigadd(s, a[x], b[y], 0), a[y], b[x], 1);
        s.lo = s.hi << 5 | s.lo >> 59;
        o[k] = s.lo >> 63 ? -(int64_t)(~s.lo) - 1 : (int64_t)s.lo;
    }
}

static uint32_t howfar(int64_t d) { int b = bitlen((uint64_t)d); return b < 4 ? 0 : b < 15 ? 1 : b < 21 ? 2 : b < 24 ? 3 : b < 28 ? 4 : 5; }

/* ---- directions, in units of 2^-30, as in vulp_obj.c */

static uint64_t isqrt64(uint64_t v)
{
    uint64_t r = 0, b = (uint64_t)1 << 62;
    while (b > v) b >>= 2;
    while (b) { if (v >= r + b) { v -= r + b; r = (r >> 1) + b; } else r >>= 1; b >>= 2; }
    return r;
}

static int64_t scale(int64_t v, int sh) { return sh > 0 ? asr64(v, sh) : v * ((int64_t)1 << -sh); }

static int top(const int64_t *v)                            /* bits of the largest component */
{
    int64_t m = 0;
    int i;
    for (i = 0; i < 3; i++) if (abs64(v[i]) > m) m = abs64(v[i]);
    return bitlen((uint64_t)m);
}

static void unit(const int64_t *v, int64_t *o)              /* v / |v|, or 0 */
{
    int s = top(v) - 30, i;
    int64_t n[3], len;
    o[0] = o[1] = o[2] = 0;
    if (s == -30) return;
    for (i = 0; i < 3; i++) n[i] = scale(v[i], s);
    len = (int64_t)isqrt64((uint64_t)(n[0] * n[0] + n[1] * n[1] + n[2] * n[2]) << 2);       /* twice the length */
    for (i = 0; i < 3; i++) o[i] = n[i] < 0 ? -(int64_t)(((uint64_t)-n[i] << 31) / (uint64_t)len) : (int64_t)(((uint64_t)n[i] << 31) / (uint64_t)len);
}

static void cross(const int64_t *a, const int64_t *b, int64_t *o)
{
    o[0] = a[1] * b[2] - a[2] * b[1]; o[1] = a[2] * b[0] - a[0] * b[2]; o[2] = a[0] * b[1] - a[1] * b[0];
}

/* the angle between a and b (components below 2^30), radians * 2^30; atan by a polynomial, about 1e-5 off */
static int64_t angle(const int64_t *a, const int64_t *b)
{
    static const int64_t A[6] = {-12585547, 56536074, -125018824, 207815708, -357151740, 1073717407};
    int64_t c[3], dot = a[0] * b[0] + a[1] * b[1] + a[2] * b[2], ln, x, t, t2, r;
    int s, i;
    cross(a, b, c);
    s = bitlen((uint64_t)abs64(dot)); i = top(c);
    if (i > s) s = i;
    if (!s) return 0;
    s -= 30;
    for (i = 0; i < 3; i++) c[i] = scale(c[i], s);
    x = abs64(scale(dot, s)); ln = (int64_t)isqrt64((uint64_t)(c[0] * c[0] + c[1] * c[1] + c[2] * c[2]));
    if (!x && !ln) return 0;
    t = ln <= x ? (ln << 30) / x : (x << 30) / ln;
    t2 = t * t >> 30;
    for (r = A[0], i = 1; i < 6; i++) r = A[i] + asr64(r * t2, 30);
    r = r * t >> 30;
    if (ln > x) r = 1686629713 - r;                         /* pi / 2 */
    return dot < 0 ? 3373259426 - r : r;                    /* pi */
}

/* ---- values */

static int step_(const Attr *a, int64_t p) { return a->mb ? expo(a, p) + 60 - a->mb : 1; }  /* one step at p, as a bit length */

static int off_by(const Attr *a, int64_t x, int64_t p)      /* |x - p|, as a bit length on the same scale */
{
    int E, f;
    int64_t d;
    if (x == p) return step_(a, p) - 12;
    if (!a->mb) { d = sub(x, p); return bitlen(d < 0 ? 0 - (uint64_t)d : (uint64_t)d); }
    E = expo(a, x); f = expo(a, p);
    if (f > E) E = f;
    return bitlen((uint64_t)abs64(fix(a, x, E) - fix(a, p, E))) + E;
}

static uint32_t level(const Attr *a, int l, int64_t p) { l = l == UNSET ? 0 : l - step_(a, p) + 12; return (uint32_t)(l < 0 ? 0 : l > 70 ? 70 : l); }

/* Number i of row r. alt: na values it often equals, p: the prediction, kind: 0..3, how p was made */
static void value(Z *z, Attr *a, size_t pos, int i, const int64_t *alt, int na, int64_t p, uint32_t kind)
{
    int S = S_ROLE + a->role * 150, k, q, hit = 0, sh = 32 - z->pbits, i2 = i > 3 ? 3 : i, ih = i & 7, l;
    uint32_t salt = (uint32_t)a->role * 0x1357u + (uint32_t)a->ty * 5 + (uint32_t)a->f32 * 77, *cx = z->cx, h, h1, h2, h3, ui = (uint32_t)i;
    int64_t want = z->enc ? load(z, a, pos) : 0, x = 0, cv[3];
    for (k = 0; k < na && !hit; k++) {                      /* same as a neighbour's? */
        for (q = 0; q < k && alt[q] != alt[k]; q++) {}
        if (q < k) continue;
        h = hm(hm(7 + salt, (uint32_t)k), kind);
        cx[0] = hm(h, ui); cx[1] = hm(h, a->eq[ih] & 0xff); cx[2] = hm(cx[0], a->pc); cx[3] = hm(hm(h, a->eq[ih] & 15), a->pc);
        hit = bit_(z, want == alt[k], 4, S + 10 + k * 4 + i2);
        if (hit) { x = alt[k]; a->pc = (a->pc * 4 + (uint32_t)k + 1) & 255; a->eq[ih] = a->eq[ih] << 2 | (uint32_t)((k & 1) + 1); }
    }
    if (!hit) { a->pc = a->pc * 4 & 255; a->eq[ih] <<= 2; }
    /* what followed the last two values; what step followed the last three steps; what followed this neighbour */
    h1 = hm(hm(ui + salt, h64(a->pv[0])), h64(a->pv[1])) >> sh;
    h2 = (hm(hm(hm(ui + salt, h64(a->ps[0])), h64(a->ps[1])), h64(a->ps[2])) >> sh) + (1u << z->pbits);
    h3 = (hm(hm(ui + salt, h64(alt[0])), 7) >> sh) + (2u << z->pbits);
    if (!hit) {
        cv[0] = z->seen[h1]; cv[1] = add(alt[0], z->seen[h2]); cv[2] = z->seen[h3];
        for (k = 0; k < 3 && !hit; k++) {
            if ((k > 0 && cv[k] == cv[0]) || (k > 1 && cv[k] == cv[1])) continue;
            h = hm(17 + salt, (uint32_t)k);
            cx[0] = hm(h, ui); cx[1] = hm(h, a->kh & 0xff); cx[2] = hm(cx[0], a->kh & 0xfff); cx[3] = hm(hm(h, a->pc), a->kh & 15);
            hit = bit_(z, want == cv[k], 4, S + 40 + k * 4 + i2);
            if (hit) { x = cv[k]; a->kh = a->kh << 2 | (uint32_t)(k + 1); }
        }
    }
    if (!hit) {
        a->kh <<= 2;
        x = add(p, num(z, sub(want, p), (uint32_t)(a->role * 4 + i2), level(a, a->er[ih] == UNSET ? UNSET : asr32(a->er[ih], 4), p),
                       i ? level(a, a->le[(i - 1) & 7], p) : 99, kind * 8 + (uint32_t)i2 * 2 + (uint32_t)(a->mb == 23)));
    }
    if (!z->enc) {                                          /* the number must fit its type */
        int bits = a->mb == 52 ? 64 : a->mb ? 32 : SIZE[a->ty] * 8, sg = a->mb || a->ty == I8 || a->ty == I16 || a->ty == I32;
        int64_t lim = bits < 64 ? (int64_t)1 << (sg ? bits - 1 : bits) : 0, lo = !sg ? 0 : a->mb ? 1 - lim : -lim;
        if (a->mb == 52 ? x == INT64_MIN : bits < 64 && (x < lo || x >= lim)) { z->bad = 1; x = 0; }
    }
    z->seen[h1] = x; z->seen[h2] = sub(x, alt[0]); z->seen[h3] = x;
    a->pv[1] = a->pv[0]; a->pv[0] = x; a->ps[2] = a->ps[1]; a->ps[1] = a->ps[0]; a->ps[0] = z->seen[h2];
    k = 0;
    if (a->mb && !x) {
        cx[0] = hm(11 + salt, ui); cx[1] = hm(cx[0], a->pc); cx[2] = hm(cx[0], (uint32_t)a->nz[ih]);
        k = bit_(z, z->enc && (z->im[pos + (a->be ? 0 : (size_t)SIZE[a->ty] - 1)] & 128), 3, S + 5);
        a->nz[ih] = (a->nz[ih] * 2 + k) & 63;
    }
    if (!z->enc) store(z, a, pos, x, k);
    a->le[ih] = l = off_by(a, x, p);
    a->er[ih] = a->er[ih] == UNSET ? l * 16 : a->er[ih] + asr32((l * 16 - a->er[ih]) * 5, 4);
}

static uint32_t row_hash(const Z *z, const Attr *a, uint32_t r)
{
    size_t p = at(a, r);
    uint32_t h = (uint32_t)a->nc;
    int i;
    for (i = 0; i < a->nc; i++) h = hm(h, h64(load(z, a, p + (size_t)i * SIZE[a->ty])));
    return h >> 16 & a->fmask;
}

static int same(const Z *z, const Attr *a, uint32_t r, uint32_t q) { return !memcmp(z->im + at(a, r), z->im + at(a, q), a->size); }

/* Is row r the same as one of the n rows f? */
static int row_hit(Z *z, Attr *a, uint32_t r, const uint32_t *f, const int *ty, int n, uint32_t kind, const int64_t *geo)
{
    int S = S_ROLE + a->role * 150 + 60, k, q, nd = 0;
    uint32_t salt = (uint32_t)a->role * 0x777u, *cx = z->cx, h, far, dn[5];
    for (k = 0; k < n; k++) {
        if (f[k] == NONE) continue;
        for (q = 0; q < nd && dn[q] != f[k] && !same(z, a, dn[q], f[k]); q++) {}
        if (q < nd) continue;
        far = 9;
        if (geo) {
            int64_t d = 0, e;
            for (q = 0; q < 3; q++) { e = abs64(to30(a, load(z, a, at(a, f[k]) + (size_t)q * SIZE[a->ty])) - geo[q]); if (e > d) d = e; }
            far = howfar(d);
        }
        h = hm(hm(80 + salt, (uint32_t)ty[k]), (uint32_t)nd);
        cx[0] = h; cx[1] = hm(h, a->rh & 0xff); cx[2] = hm(h, far + 100); cx[3] = hm(hm(h, far), a->rh & 15); cx[4] = hm(hm(h, kind), a->rh & 0xfff);
        if (bit_(z, z->enc && same(z, a, r, f[k]), 5, S + ty[k] * 8 + nd)) {
            if (!z->enc) memcpy(z->im + at(a, r), z->im + at(a, f[k]), a->size);
            a->rh = a->rh << 3 | (uint32_t)ty[k];
            return 1;
        }
        dn[nd++] = f[k];
    }
    a->rh = a->rh << 3 | 7;
    return 0;
}

static int64_t guess(const Attr *a, int64_t x, int64_t y, int64_t w, uint32_t kind)
{
    int E = expo(a, x), e;
    if (kind == 2) return x;
    if (!a->mb) { if (abs64(x) >> 60 || abs64(y) >> 60 || abs64(w) >> 60) return x; }
    else {
        e = expo(a, y); if (e > E) E = e;
        e = expo(a, w); if (e > E) E = e;
        x = fix(a, x, E); y = fix(a, y, E); w = fix(a, w, E);
    }
    x = kind == 0 ? asr64(x + y, 1) : kind == 3 ? x + y - w : x + y - w - asr64(x + y - 2 * w, 3);      /* 1: damped */
    return unfix(a, x, E);
}

/* Row r, predicted from the rows f: A, B, C and another one that is often equal (or NONE). kind: 0 halfway between A
 * and B, 1 across the edge A-B from C, 2 at A, 3 the fourth corner of the parallelogram A C B. geo: a predicted
 * direction, or NULL; fine: the same in units of 2^-59, or NULL. whole: first ask whether the whole row is a repeat. */
static void row2(Z *z, Attr *a, uint32_t r, const uint32_t *f, uint32_t kind, const int64_t *geo, const int64_t *fine, int whole)
{
    static const int T5[5] = {0, 1, 2, 3, 4}, T1[1] = {5};
    uint32_t rf[5];
    size_t p = at(a, r), q[4], s = SIZE[a->ty];
    int o[3] = {0, 1, 2}, i, k, big = 0;
    for (k = 0; k < 4; k++) q[k] = f[k] != NONE ? at(a, f[k]) : 0;
    a->pc = 0;
    if (whole) {
        uint32_t key = f[3] != NONE ? f[3] : f[0], h = 0;
        rf[0] = f[3]; rf[1] = f[0]; rf[2] = f[1]; rf[3] = f[2]; rf[4] = NONE;
        if (key != NONE) { h = row_hash(z, a, key); rf[4] = z->fol[h]; z->fol[h] = r; }
        if (row_hit(z, a, r, rf, T5, 5, kind, geo)) return;
    } else if (a->role == POS && f[0] != NONE) {            /* what came after this position before */
        uint32_t h = row_hash(z, a, f[0]);
        rf[0] = z->fol[h]; z->fol[h] = r;
        if (rf[0] != NONE && row_hit(z, a, r, rf, T1, 1, kind, NULL)) return;
    }
    if (geo) {                                              /* the largest component last: the others fix it */
        for (k = 1; k < 3; k++) if (abs64(geo[k]) > abs64(geo[big])) big = k;
        o[0] = (big + 1) % 3; o[1] = (big + 2) % 3; o[2] = big;
    }
    for (k = 0; k < a->nc && !z->bad; k++) {
        int64_t alt[4], g;
        int na = 1;
        i = geo && k < 3 ? o[k] : k;
        alt[0] = f[0] != NONE ? load(z, a, q[0] + (size_t)i * s) : 0;
        if (geo && k < 3) {
            g = geo[i];
            if (fine) g = unfix(a, fine[i], bias(a));
            else if (k == 2 && a->fine && a->mb == 52) {
                int64_t u = to59(a, load(z, a, p + (size_t)o[0] * s)), v = to59(a, load(z, a, p + (size_t)o[1] * s));
                u = rest59(u, v); g = unfix(a, g < 0 ? -u : u, bias(a));
            } else {
                if (k == 2) {
                    int64_t u = to30(a, load(z, a, p + (size_t)o[0] * s)), v = to30(a, load(z, a, p + (size_t)o[1] * s));
                    if (abs64(u) <= ONE30 && abs64(v) <= ONE30 && u * u + v * v < ONE30 * ONE30) {
                        u = (int64_t)isqrt64((uint64_t)(ONE30 * ONE30 - u * u - v * v));
                        g = g < 0 ? -u : u;
                    }
                }
                g = from30(a, g);
            }
        } else {
            int64_t b = f[1] != NONE ? load(z, a, q[1] + (size_t)i * s) : alt[0], c = f[2] != NONE ? load(z, a, q[2] + (size_t)i * s) : b;
            if (f[1] != NONE) alt[na++] = b;
            if (f[2] != NONE) alt[na++] = c;
            if (f[3] != NONE) alt[na++] = load(z, a, q[3] + (size_t)i * s);
            g = guess(a, alt[0], b, c, kind);
        }
        value(z, a, p + (size_t)i * s, i, alt, na, g, kind);
    }
}
static void row(Z *z, Attr *a, uint32_t r, const uint32_t *f, uint32_t kind, const int64_t *geo, int whole) { row2(z, a, r, f, kind, geo, NULL, whole); }


/* ---- the layout */

static uint32_t word(Z *z)
{
    uint32_t v = 0;
    if (z->nlay - z->lp < 4) { z->bad = 1; return 0; }
    v = (uint32_t)rd(z->lay + z->lp, 4, 0); z->lp += 4;
    return v;
}

static int claim(Z *z, size_t p, size_t n)                  /* mark n bytes as described; 0 if they are not there or taken */
{
    if (p > z->n || n > z->n - p || memchr(z->used + p, 1, n)) { z->bad = 1; return 0; }
    memset(z->used + p, 1, n);
    return 1;
}

/* One array: role | type << 8 | big-endian << 12, numbers per row, rows, offset, step, rows per step. rows: how many it
 * must have, or 0. */
static int array(Z *z, Attr *a, uint32_t rows)
{
    uint32_t w = word(z), i, all;
    memset(a, 0, sizeof *a);
    a->role = (int)(w & 255); a->ty = (int)(w >> 8 & 15); a->be = (int)(w >> 12 & 1);
    a->ixd = (int)(w >> 13 & 1); a->fine = (int)(w >> 14 & 1); w >>= 15;
                                                            /* ixd: each corner names a row; an array with the numbers follows. fine: unit vectors in full precision */
    a->nc = (int)(i = word(z)); a->n = word(z); a->off = word(z); a->step = word(z); a->per = word(z);
    if (z->bad || w || a->role > QUA || a->ty > I64 || i < 1 || i > MAXNC || !a->n || a->n > z->n || !a->per || (rows && a->n != rows)
        || ((a->role == NRM || a->role == BIN) && (a->nc != 3 || a->ty > U16)) || (a->role == TAN && (a->nc < 3 || a->nc > 4 || a->ty > U16))
        || ((a->role == TRK || a->role == QUA) && a->ty > F64) || (a->role == QUA && a->nc != 4) || (a->role == EDG && (a->nc != 1 || a->ty != I32 || a->ixd)) || (a->role == POS && (a->nc != 3 || a->ty > F64))) { z->bad = 1; return 0; }
    a->size = (size_t)a->nc * SIZE[a->ty]; a->mb = a->ty == F32 ? 23 : a->ty == F64 ? 52 : 0;
    if (!a->step) a->step = a->size * a->per;
    if (a->off == NONE) a->off = z->next;                    /* right after the array before it in the layout */
    z->next = a->off + (size_t)a->nc * a->n * SIZE[a->ty];
    all = (a->n - 1) / a->per + 1;                          /* runs; the last one may be shorter */
    if (a->per > z->n / a->size || (uint64_t)(all - 1) * a->step > z->n) { z->bad = 1; return 0; }
    for (i = 0; i < all; i++) if (!claim(z, a->off + (size_t)i * a->step, (i + 1 < all ? a->per : a->n - i * a->per) * a->size)) return 0;
    for (i = 0; i < 8; i++) a->er[i] = a->le[i] = UNSET;
    a->fmask = ((uint32_t)1 << (bitlen(a->n) < 4 ? 4 : bitlen(a->n) > 16 ? 16 : bitlen(a->n))) - 1;
    return 1;
}

static void begin(Z *z, Attr *a)                            /* just before the first row */
{
    uint32_t i, o;
    int k;
    memset(z->fol, 255, ((size_t)a->fmask + 1) * 4);
    if (a->ty != F64) return;
    if (z->enc) {
        a->f32 = 1;
        for (i = 0; i < a->n && a->f32; i++) for (k = 0; k < a->nc; k++) if (!narrow(rd(z->im + at(a, i) + (size_t)k * 8, 8, a->be), &o)) a->f32 = 0;
    }
    z->cx[0] = 999; a->f32 = bit_(z, a->f32, 1, S_FACE + 60);
    if (a->f32) a->mb = 23;
}

/* A track: numbers over time, predicted along a line or a curve through the rows before, whichever has worked best */
static void track(Z *z, Attr *a)
{
    static const int TY[3] = {1, 4, 2};
    uint32_t r, h, f[3];
    int i, j, k, n, last;
    begin(z, a);
    for (r = 0; r < a->n && !z->bad; r++) {
        size_t p = at(a, r), s = SIZE[a->ty];
        int64_t unit = ONE30 * ONE30, big = -1;
        f[0] = f[1] = f[2] = NONE; a->pc = 0;
        if (r) {
            h = hm(row_hash(z, a, r - 1), r > 1 ? row_hash(z, a, r - 2) : 0) >> 16 & a->fmask;
            f[0] = r - 1; f[1] = z->fol[h]; if (r > 1) f[2] = r - 2;
            z->fol[h] = r;
            if (a->nc > 1 && row_hit(z, a, r, f, TY, 3, 2, NULL)) continue;
        }
        last = a->nc - 1;
        if (a->role == QUA && r) for (i = 0; i < 4; i++) {      /* a unit quaternion: the number that was largest follows from the others */
            int64_t x = abs64(to30(a, load(z, a, at(a, r - 1) + (size_t)i * s)));
            if (x >= big) { big = x; last = i; }
        }
        for (j = 0; j < a->nc && !z->bad; j++) {
            int64_t v[3], alt[2], g[5], x, y, w;
            int *ts, best = 0, na = 1, E = 1, e;
            i = j == a->nc - 1 ? last : j + (j >= last); ts = a->ts[i & 7]; n = 4;
            for (k = 0; k < 3; k++) { v[k] = r > (uint32_t)k ? load(z, a, at(a, r - 1 - (uint32_t)k) + (size_t)i * s) : k ? v[k - 1] : 0; e = expo(a, v[k]); if (e > E) E = e; }
            x = fix(a, v[0], E); y = fix(a, v[1], E); w = fix(a, v[2], E);
            g[0] = v[0]; g[1] = unfix(a, x + asr64(x - y, 1), E); g[2] = unfix(a, 2 * x - y, E); g[3] = unfix(a, 3 * x - 3 * y + w, E);
            if (a->role == QUA && i == last && unit > 0) {
                w = (int64_t)isqrt64((uint64_t)unit); g[n++] = from30(a, 2 * x - y < 0 ? -w : w);
            }
            for (k = 1; k < n; k++) if (ts[k] < ts[best]) best = k;
            alt[0] = v[0];
            if (a->nc > 1) { if (r > 1) alt[na++] = v[1]; }
            else if (f[1] != NONE) alt[na++] = load(z, a, at(a, f[1]));
            value(z, a, p + (size_t)i * s, i, alt, na, g[best], (uint32_t)best);
            x = load(z, a, p + (size_t)i * s);
            if (a->role == QUA) { w = to30(a, x); unit = abs64(w) > ONE30 ? 0 : unit - w * w; }
            for (k = 0; k < n; k++) ts[k] += asr32((off_by(a, x, g[k]) - step_(a, x) + 12) * 16 - ts[k], 2);
        }
    }
}

static void table(Z *z, Attr *a)
{
    uint32_t r, f[4];
    begin(z, a);
    f[3] = NONE;
    for (r = 0; r < a->n && !z->bad; r++) {
        f[0] = r ? r - 1 : NONE; f[1] = r > 1 ? r - 2 : NONE; f[2] = r > 2 ? r - 3 : NONE;
        row(z, a, r, f, 2, NULL, a->nc > 1);
    }
}

/* ---- faces */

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

static void eopen(Z *z, uint32_t from, uint32_t to, uint32_t third, uint32_t cor, uint32_t rfrom, uint32_t rto)
{
    uint32_t i = z->efree;
    Edge *d;
    if (i != NONE) z->efree = z->e[i].onext;
    else {
        if (z->ne == z->emax) return;                       /* too many: this edge will not be found */
        if (z->ne == z->ecap) {
            uint32_t c = z->ecap + z->ecap / 2;
            if (c > z->emax) c = z->emax;
            d = (Edge *)realloc(z->e, c * sizeof(Edge));
            if (!d) { z->bad = z->nomem = 1; return; }
            z->e = d; z->ecap = c;
        }
        i = z->ne++;
    }
    d = &z->e[i];
    d->from = from; d->to = to; d->third = third; d->cor = cor; d->rfrom = rfrom; d->rto = rto;
    d->oprev = d->iprev = NONE; d->onext = z->eo[from]; d->inext = z->ei[to];
    if (d->onext != NONE) z->e[d->onext].oprev = i;
    if (d->inext != NONE) z->e[d->inext].iprev = i;
    z->eo[from] = i; z->ei[to] = i;
}

typedef struct { uint32_t id[16], hint[16]; int typ[16], n; } Cand;

static void cand(const Z *z, Cand *c, uint32_t id, int typ, uint32_t hint)
{
    int i;
    if (id >= z->np || c->n == 16) return;
    for (i = 0; i < c->n; i++) if (c->id[i] == id) return;
    c->id[c->n] = id; c->hint[c->n] = hint; c->typ[c->n++] = typ;
}

/* A number below lim: one of the nc guesses cd (of kinds ct), or its distance to from */
static uint32_t pick(Z *z, int g, uint32_t want, const uint32_t *cd, const int *ct, int nc, uint32_t from, uint32_t lim, uint32_t ctx)
{
    uint32_t *cx = z->cx, *ah = &z->ah[g], dn[7], h;
    int nd = 0, k, q;
    int64_t d;
    for (k = 0; k < nc; k++) {
        if (cd[k] >= lim) continue;
        for (q = 0; q < nd && dn[q] != cd[k]; q++) {}
        if (q < nd) continue;
        h = hm(hm(50 + (uint32_t)g, (uint32_t)ct[k]), (uint32_t)nd);
        cx[0] = h; cx[1] = hm(h, *ah & 0xf); cx[2] = hm(h, *ah & 0xfff); cx[3] = hm(h, ctx + 0x100); cx[4] = hm(hm(h, ctx), *ah & 0xff);
        if (bit_(z, want == cd[k], 5, S_PICK + g * 72 + ct[k] * 8 + nd)) { *ah = *ah << 3 | (uint32_t)(ct[k] & 7); return cd[k]; }
        dn[nd++] = cd[k];
    }
    *ah = *ah << 3 | 7;
    d = (int64_t)from + num(z, (int64_t)want - (int64_t)from, (g < 2 ? 50 : 55) + (uint32_t)g, (uint32_t)z->lastnb, (uint32_t)ct[0], 0);
    if (d < 0 || d >= (int64_t)lim) { z->bad = 1; d = 0; }
    return (uint32_t)d;
}

static void touch(Z *z, uint32_t v, const uint32_t *f, uint32_t kind)       /* vertex v is done; how it was predicted */
{
    uint32_t *r = z->ref + (size_t)v * 5;
    memcpy(r, f, 16); r[4] = kind;
    z->order[z->nord++] = v;
}

/* One face with n corners, whose numbers go to or come from ix[c0...] */
static void face(Z *z, Attr *P, uint32_t c0, int n)
{
    uint32_t *f = z->ix + c0, id[MAXC], *cx = z->cx, h, e;
    int i, j, q, m;
    for (j = 0; j < n && !z->bad; j++) {
        Cand c;
        uint32_t v = f[j], want = NONE, got = NONE, pr = j ? f[j - 1] : z->nfaces ? z->lastr : 0, R[4] = {NONE, NONE, NONE, NONE}, kind = 2, hint = NONE;
        int jj = j > 3 ? 3 : j, j2 = j > 2 ? 2 : j, fresh;
        c.n = 0;
        if (z->enc) want = z->seenc[z->canon[v]];
        if (j >= 2) for (e = z->eo[id[0]], i = 0; e != NONE && i < 4; i++, e = z->e[e].onext) cand(z, &c, z->e[e].to, j == n - 1 ? i : i + 4, z->e[e].rto);
        if (j) for (e = z->ei[id[j - 1]], i = 0; e != NONE && i < 4; i++, e = z->e[e].inext) cand(z, &c, z->e[e].from, j >= 2 ? 4 + i : i, z->e[e].rfrom);
        if (z->nfaces) {
            for (i = 0; i < 3; i++) cand(z, &c, z->p1[i], 8 + i, NONE);
            if (j) cand(z, &c, id[j - 1] + 1, 11, NONE);
            cand(z, &c, z->p1[j2] + 1, 12, NONE);
            if (z->nfaces > 1) for (i = 0; i < 3; i++) cand(z, &c, z->p2[i], 13 + i, NONE);
        }
        for (i = m = 0; i < c.n; i++) {                     /* not a corner this face has already */
            for (q = 0; q < j && q < 4 && c.id[i] != id[q]; q++) {}
            if (q < j && q < 4) continue;
            c.id[m] = c.id[i]; c.hint[m] = c.hint[i]; c.typ[m++] = c.typ[i];
        }
        c.n = m;
        h = hm((uint32_t)(jj * 8 + (n > 4 ? 4 : n) * 64), 1);
        cx[0] = h; cx[1] = hm(h, z->hist & 0xfff); cx[2] = hm(h, z->hist & 0xffffff); cx[3] = hm(h, c.n ? (uint32_t)c.typ[0] : 99);
        cx[4] = hm(cx[3], z->pat & 0xffff); cx[3] = hm(cx[3], z->hist & 63); cx[5] = hm(hm(h, (uint32_t)c.n), z->pat);
        fresh = bit_(z, want == NONE, 6, S_FACE + jj);
        z->hist = z->hist << 1 | (uint32_t)fresh;
        R[0] = j ? f[j - 1] : z->nfaces ? z->c2r[z->p1[2]] : NONE;
        R[1] = j >= 2 ? f[j == 2 && n == 3 ? 0 : j - 2] : z->nfaces ? z->c2r[z->p1[1]] : NONE;
        if (j == 2) {
            e = efind(z, id[1], id[0]); kind = n > 3 ? 2 : 0;
            if (e != NONE) { R[2] = z->c2r[z->e[e].third]; kind = 1; }
        } else if (j == 3 && n == 4) { R[1] = f[0]; R[2] = f[1]; kind = 3; }
        if (R[2] == NONE && z->nfaces) R[2] = z->c2r[z->np - 1];
        if (fresh) {
            static const int CT[2] = {0, 1};
            uint32_t cd[2];
            cd[0] = z->maxr; cd[1] = pr + 1;
            z->pat = z->pat << 4 | 14;
            v = pick(z, 0, v, cd, CT, 2, pr, z->nv, 20 + (uint32_t)jj);
            if (z->bad || z->r2c[v] != NONE) { z->bad = 1; return; }
            row(z, P, v, R, kind, NULL, 0);
            got = z->np++; z->c2r[got] = v; z->r2c[v] = got;
            if (z->enc) z->seenc[z->canon[v]] = got;
            touch(z, v, R, kind);
        } else {
            static const int CT[7] = {2, 3, 4, 5, 6, 7, 8};
            uint32_t cd[7], t0;
            for (i = 0; i < c.n && got == NONE; i++) {
                h = hm(hm((uint32_t)jj, 2), (uint32_t)c.typ[i]);
                cx[0] = h; cx[1] = hm(h, (uint32_t)i); cx[2] = hm(h, z->pat & 0xff); cx[3] = hm(cx[1], z->pat & 0xfff); cx[4] = hm(cx[1], z->pat); cx[5] = hm(cx[1], z->hist & 0x1ff);
                if (bit_(z, c.id[i] == want, 6, S_FACE + 8 + j2 * 16 + c.typ[i])) { got = c.id[i]; hint = c.hint[i]; z->pat = z->pat << 4 | (uint32_t)c.typ[i]; }
            }
            if (got == NONE) {
                int64_t d = j ? id[j - 1] : z->nfaces ? z->p1[0] : 0;
                z->pat = z->pat << 4 | 15;
                d += num(z, (int64_t)want - d, 52 + (uint32_t)jj, (uint32_t)z->lastnb, z->pat & 0xff, 0);
                if (d < 0 || d >= (int64_t)z->np) { z->bad = 1; return; }
                got = (uint32_t)d;
            }
            t0 = z->c2r[got];
            cd[0] = hint; cd[1] = t0; cd[2] = z->maxr; cd[3] = z->prev[t0]; cd[4] = pr + 1;
            cd[5] = cd[3] != NONE ? z->prev[cd[3]] : NONE; cd[6] = cd[5] != NONE ? z->prev[cd[5]] : NONE;
            v = pick(z, 1, v, cd, CT, 7, pr, z->nv, (uint32_t)(jj * 2 + (hint == t0) + 8 * (cd[3] != NONE) + 16 * (hint != NONE)));
            if (z->bad) return;
            if (z->r2c[v] == NONE) {                        /* another vertex at the same position */
                z->r2c[v] = got; z->prev[v] = t0; z->c2r[got] = v; R[3] = t0;
                if (!z->enc) memcpy(z->im + at(P, v), z->im + at(P, t0), P->size);
                touch(z, v, R, kind);
            } else if (z->r2c[v] != got) { z->bad = 1; return; }
        }
        if (v >= z->maxr) z->maxr = v + 1;
        id[j] = got; f[j] = v;
    }
    if (z->bad) return;
    z->lastr = f[0];
    for (j = 0; j < n && !z->bad; j++) {
        uint32_t x = (uint32_t)(j + 1) % (uint32_t)n, y = (uint32_t)(j + 2) % (uint32_t)n;
        e = efind(z, id[x], id[j]);
        if (e != NONE) { z->twin[c0 + (uint32_t)j] = z->e[e].cor; eclose(z, e); }
        else eopen(z, id[j], id[x], id[y], c0 + (uint32_t)j, f[j], f[x]);
    }
    memcpy(z->p2, z->p1, sizeof z->p1);
    for (i = 0; i < 3; i++) z->p1[i] = id[n - 3 + i];
    z->nfaces++;
}

/* encoder: the vertices with equal positions */
static void weld(Z *z, const Attr *P)
{
    uint32_t mask = 1024, *h, i, q;
    int k;
    while (mask < z->nv * 2) mask *= 2;
    h = (uint32_t *)take(z, mask, 4, 255); z->canon = (uint32_t *)take(z, z->nv, 4, 0); z->seenc = (uint32_t *)take(z, z->nv, 4, 255);
    for (i = 0; i < z->nv && !z->bad; i++) {
        const uint8_t *p = z->im + at(P, i);
        for (q = 0, k = 0; k < (int)P->size; k += 4) q = hm(q, (uint32_t)rd(p + k, 4, 0));
        for (q &= mask - 1, k = 0; h[q] != NONE && !same(z, P, h[q], i); q = (q + 1) & (mask - 1)) if (++k > PROBES) { z->bad = 1; break; }
        if (h[q] == NONE) h[q] = i;
        z->canon[i] = h[q];
    }
    free(h);
    if (h) z->room += (size_t)mask * 4;
}

static uint32_t nx(const Z *z, uint32_t c) { return z->cj[c] + 1 == z->cn[c] ? c - z->cj[c] : c + 1; }
static uint32_t pv(const Z *z, uint32_t c) { return z->cj[c] ? c - 1 : c + z->cn[c] - 1; }

/* ---- normals */


static int64_t add61(int64_t a, int64_t b)                   /* a + b, kept within 2^61: areas are at most 2^52, but a file can repeat a face often */
{
    const int64_t lim = (int64_t)1 << 61;
    a += b;
    return a > lim ? lim : a < -lim ? -lim : a;
}

/* Sums of the normals of the faces around each vertex: weighted by the angle there (sum[0..2]), equally ([3..5]) and by
 * area ([6..8]); and around each point. fn: the normal of each face, or NULL */
static void sums(Z *z, const Attr *P, int64_t *sum, int64_t *psum, int64_t *fn, int64_t *ang)
{
    uint32_t c0 = 0, i, j, fi;
    int64_t u[MAXC][3], N[3], c[3], nn[3], a[3], b[3];
    int k, G = 1, e;
    for (i = 0; i < z->nv; i++) for (k = 0; k < 3; k++) { e = expo(P, load(z, P, at(P, i) + (size_t)k * SIZE[P->ty])); if (e > G) G = e; }
    for (fi = 0; fi < z->nf; fi++) {
        uint32_t n = z->cn[c0], *f = z->ix + c0;
        int t = 0, E = 1, sh;
        c0 += n;
        for (j = 0; j < n; j++) for (k = 0; k < 3; k++) { u[j][k] = load(z, P, at(P, f[j]) + (size_t)k * SIZE[P->ty]); e = expo(P, u[j][k]); if (e > E) E = e; }
        for (k = 0; k < 3; k++) N[k] = fix(P, u[0][k], E);
        for (j = 0; j < n; j++) { for (k = 0; k < 3; k++) u[j][k] = fix(P, u[j][k], E) - N[k]; e = top(u[j]); if (e > t) t = e; }
        if (!t) continue;
        t -= n > 4 ? 25 : 29;
        for (j = 0; j < n; j++) for (k = 0; k < 3; k++) u[j][k] = scale(u[j][k], t);
        N[0] = N[1] = N[2] = 0;
        for (j = 1; j + 1 < n; j++) { cross(u[j], u[j + 1], c); for (k = 0; k < 3; k++) N[k] += c[k]; }
        unit(N, nn);
        if (fn) memcpy(fn + (size_t)fi * 3, nn, 24);
        sh = 2 * (G + 39 - E - t);
        for (k = 0; k < 3; k++) N[k] = sh > 62 ? 0 : asr64(N[k], sh);
        for (j = 0; j < n; j++) {
            int64_t w, *s = sum + (size_t)f[j] * 9, *v = psum + (size_t)z->r2c[f[j]] * 9;
            for (k = 0; k < 3; k++) { a[k] = u[(j + 1) % n][k] - u[j][k]; b[k] = u[(j + n - 1) % n][k] - u[j][k]; }
            w = angle(a, b);
            if (ang) ang[c0 - n + j] = w;
            for (k = 0; k < 3; k++) { c[k] = asr64(nn[k] * w, 30); s[k] += c[k]; s[3 + k] += nn[k]; s[6 + k] = add61(s[6 + k], N[k]); v[k] += c[k]; v[3 + k] += nn[k]; v[6 + k] = add61(v[6 + k], N[k]); }
        }
    }
}

static void score(const Z *z, Attr *a, uint32_t r, int64_t pr[][3], int n)        /* which predictions have been the best lately */
{
    int w, k;
    for (w = 0; w < n; w++) {
        int64_t e = 0;
        for (k = 0; k < 3; k++) e += abs64(to30(a, load(z, a, at(a, r) + (size_t)k * SIZE[a->ty])) - pr[w][k]);
        a->score[w] += asr64((e > 2 * ONE30 ? 2 * ONE30 : e) - a->score[w], 3);
    }
}

static void normals(Z *z, Attr *a, const int64_t *sum, const int64_t *psum)
{
    uint32_t i;
    int w;
    for (i = 0; i < z->nord && !z->bad; i++) {
        uint32_t v = z->order[i], *R = z->ref + (size_t)v * 5;
        int64_t pr[4][3];
        int best = 0;
        for (w = 0; w < 4; w++) { unit(w < 3 ? sum + (size_t)v * 9 + w * 3 : z->r2c[v] != NONE ? psum + (size_t)z->r2c[v] * 9 : sum + (size_t)v * 9, pr[w]); if (a->score[w] < a->score[best]) best = w; }
        row(z, a, v, R, R[4], pr[best], 1);
        score(z, a, v, pr, 4);
    }
}

/* ---- tangents: along the first texture coordinate, at right angles to the normal */

static uint32_t src(const Z *z, const Src *s, uint32_t c, uint32_t v)       /* the row of s at corner c, or of vertex v if c is NONE */
{
    if (!s->a || (s->corner && c == NONE)) return NONE;
    return !s->corner ? v : s->i ? (uint32_t)rd(z->im + at(s->i, c), SIZE[s->i->ty], s->i->be) : c;
}

static void dir(const Z *z, const Attr *a, uint32_t r, int64_t *o)          /* row r as a direction, or 0 */
{
    int k;
    o[0] = o[1] = o[2] = 0;
    if (r == NONE) return;
    for (k = 0; k < 3; k++) o[k] = to30(a, load(z, a, at(a, r) + (size_t)k * SIZE[a->ty]));
    for (k = 0; k < 3; k++) if (abs64(o[k]) > ONE30 + ONE30 / 2) o[0] = o[1] = o[2] = 0;
}

static void flat(const int64_t *t, const int64_t *n, int sg, int64_t *o)    /* the part of t that is at right angles to n, as a unit vector */
{
    int64_t d = asr64(asr64(t[0] * n[0], 2) + asr64(t[1] * n[1], 2) + asr64(t[2] * n[2], 2), 28), v[3];
    int k;
    for (k = 0; k < 3; k++) v[k] = t[k] - (abs64(d) >> 31 ? 0 : asr64(n[k] * d, 30));
    unit(v, o);
    if (sg < 0) for (k = 0; k < 3; k++) o[k] = -o[k];
}

/* The direction in which the first texture coordinate grows, for each face (ft) and summed up around each vertex (vt) */
static void tangents(Z *z, const Attr *P, const Src *U, int64_t *ft, int64_t *vt)
{
    uint32_t c0 = 0, fi;
    int i, k;
    for (fi = 0; fi < z->nf; fi++) {
        uint32_t n = z->cn[c0], c[3], *f = z->ix + c0;
        int64_t u[3][3], w[2][2], N[3], *o = ft + (size_t)fi * 3;
        int E = 1, e, t;
        for (i = 0; i < 3; i++) for (k = 0; k < 3; k++) { u[i][k] = load(z, P, at(P, f[i]) + (size_t)k * SIZE[P->ty]); e = expo(P, u[i][k]); if (e > E) E = e; }
        for (i = 0; i < 3; i++) for (k = 0; k < 3; k++) u[i][k] = fix(P, u[i][k], E);
        for (i = 2; i >= 0; i--) for (k = 0; k < 3; k++) u[i][k] -= u[0][k];
        t = top(u[1]); e = top(u[2]); t = (e > t ? e : t) - 29;
        for (i = 1; i < 3; i++) for (k = 0; k < 3; k++) u[i][k] = scale(u[i][k], t);
        for (i = 0; i < 3; i++) c[i] = src(z, U, c0 + (uint32_t)i, f[i]);
        for (k = 0; k < 2; k++) {                           /* how both texture coordinates change along two edges */
            for (E = 1, i = 0; i < 3; i++) { N[i] = load(z, U->a, at(U->a, c[i]) + (size_t)k * SIZE[U->a->ty]); e = expo(U->a, N[i]); if (e > E) E = e; }
            for (i = 0; i < 3; i++) N[i] = fix(U->a, N[i], E);
            N[1] -= N[0]; N[2] -= N[0]; N[0] = 0;
            e = top(N) - 29;
            w[k][0] = scale(N[1], e); w[k][1] = scale(N[2], e);
        }
        e = w[0][0] * w[1][1] < w[0][1] * w[1][0] ? -1 : 1;
        for (k = 0; k < 3; k++) N[k] = e * (u[1][k] * w[1][1] - u[2][k] * w[1][0]);
        unit(N, o);
        for (i = 0; i < (int)n; i++) for (k = 0; k < 3; k++) vt[(size_t)f[i] * 3 + k] += asr64(o[k], 4);
        c0 += n;
    }
}

/* Row r of a, a tangent or binormal, at corner c (of face f; or NONE) and vertex v */
static void side(Z *z, Attr *a, uint32_t r, const uint32_t *R, uint32_t kind, const Src *S, const int64_t *ft, const int64_t *vt, uint32_t c, uint32_t f, uint32_t v)
{
    static const int64_t zero[3] = {0, 0, 0};
    uint32_t rn = src(z, &S[0], c, v), rt = src(z, &S[1], c, v);
    int64_t n[3], t[3], pr[4][3], fine[3], d = 0;
    int k, best = 0;
    if (!a->sg) a->sg = 1;
    if (a->role == BIN && rn != NONE && rt != NONE) {       /* normal x tangent, or the opposite */
        int64_t x[3], y[3];
        for (k = 0; k < 3; k++) { x[k] = to59(S[0].a, load(z, S[0].a, at(S[0].a, rn) + (size_t)k * SIZE[S[0].a->ty])); y[k] = to59(S[1].a, load(z, S[1].a, at(S[1].a, rt) + (size_t)k * SIZE[S[1].a->ty])); }
        cross59(x, y, fine);
        for (k = 0; k < 3; k++) { if (a->sg < 0) fine[k] = -fine[k]; t[k] = asr64(fine[k], 29); if (abs64(t[k]) >> 31) t[k] = 0; }
        row2(z, a, r, R, kind, t, a->mb ? fine : NULL, 1);
    } else {
        dir(z, S[0].a, rn, n);
        unit(vt ? vt + (size_t)v * 3 : zero, t); flat(t, n, a->sg, pr[0]);
        flat(ft && f != NONE ? ft + (size_t)f * 3 : zero, n, a->sg, pr[1]);
        dir(z, a, R[3] != NONE ? R[3] : R[1], t); flat(t, n, 1, pr[2]);
        dir(z, a, R[0], t); flat(t, n, 1, pr[3]);
        for (k = 1; k < 4; k++) if (a->score[k] < a->score[best]) best = k;
        row2(z, a, r, R, kind, pr[best], NULL, 1);
        score(z, a, r, pr, 4);
        memcpy(t, pr[f != NONE], sizeof t);
    }
    dir(z, a, r, n);
    for (k = 0; k < 3; k++) d += asr64(t[k] * n[k], 2);
    if (d < 0) a->sg = -a->sg;
}

/* The normal of a smooth part of the surface at corner c: of its face and those after it on both sides, up to an edge whose
 * faces differ by more than an angle with the cosine lim. Equally weighted (o[0]) and by angle (o[1]) */
static void fan(const Z *z, const int64_t *fn, const int64_t *ang, const uint32_t *cf, uint32_t c, int64_t lim, int64_t (*o)[3])
{
    int64_t s[2][3];
    int way, i, k;
    for (k = 0; k < 3; k++) { s[0][k] = fn[(size_t)cf[c] * 3 + k]; s[1][k] = asr64(s[0][k] * ang[c], 30); }
    for (way = 0; way < 2; way++) {
        uint32_t u = c, m;
        for (i = 0; i < WALK; i++) {
            const int64_t *A = fn + (size_t)cf[u] * 3, *B;
            int64_t d = 0;
            m = z->twin[way ? u : pv(z, u)];
            if (m == NONE) break;
            if (way) m = nx(z, m);
            if (m == c) { way = 2; break; }                 /* all the way round */
            B = fn + (size_t)cf[m] * 3;
            for (k = 0; k < 3; k++) d += asr64(A[k] * B[k], 30);
            if (d < lim) break;
            for (k = 0; k < 3; k++) { s[0][k] += B[k]; s[1][k] += asr64(B[k] * ang[m], 30); }
            u = m;
        }
    }
    unit(s[0], o[0]); unit(s[1], o[1]);
}

/* An array with a row per corner, or (I) one where each corner names a row: predicted from the corners before, and from
 * the face across the edge; normals from the shape */
static void corners(Z *z, Attr *a, const Attr *I, const int64_t *fn, const int64_t *ang, const uint32_t *cf, const int64_t *psum, const Src *S, const int64_t *ft, const int64_t *vt)
{
    const int role = a->role;
    uint32_t *last = (uint32_t *)take(z, z->nv, 4, 255), *last2 = NULL, *x = NULL, c, top_ = 0, f = 0, i;
    uint8_t *done = NULL;
    int g = a->role == UV ? 2 : a->role == NRM ? 3 : 4, k;
    if (I) { last2 = (uint32_t *)take(z, z->nv, 4, 255); x = (uint32_t *)take(z, z->nc, 4, 0); done = (uint8_t *)take(z, a->n, 1, 0); }
    begin(z, a);
#define ROW(c) (x ? x[c] : (c))
    for (c = 0; c < z->nc && !z->bad; c++) {
        uint32_t j = z->cj[c], n = z->cn[c], c0 = c - j, v = z->ix[c], t = z->twin[c], q = z->twin[pv(z, c)], R[4], kind = 2, r = c, t1 = NONE, t2 = NONE;
        int fresh = 1;
        if (t != NONE && nx(z, t) < c) t1 = ROW(nx(z, t));  /* this corner, as the faces across its two edges have it */
        if (q != NONE && q < c) t2 = ROW(q);
        R[0] = c ? ROW(c - 1) : NONE; R[1] = c > 1 ? ROW(c - 2) : NONE; R[2] = NONE; R[3] = t1 != NONE ? t1 : t2 != NONE ? t2 : last[v];
        if (x) {
            static const int CT[7] = {0, 1, 2, 3, 4, 5, 6};
            uint32_t cd[7];
            cd[0] = t1; cd[1] = t2; cd[2] = last[v]; cd[3] = top_; cd[4] = R[0]; cd[5] = R[0] == NONE ? NONE : R[0] + 1; cd[6] = last2[v];
            if (z->enc) { r = (uint32_t)rd(z->im + at(I, c), SIZE[I->ty], I->be); if (r >= a->n) { z->bad = 1; break; } }
            r = pick(z, g, r, cd, CT, 7, R[0] == NONE ? 0 : R[0], a->n, (uint32_t)((t1 != NONE) + 2 * (t2 != NONE) + 4 * (t1 == t2) + 8 * (last[v] != NONE)
                     + 16 * (last[v] == t1) + 32 * (R[0] == t1 || R[0] == t2) + 64 * (j == 0)));
            if (!z->enc) { if (SIZE[I->ty] < 4 && r >> (8 * SIZE[I->ty])) { z->bad = 1; break; } wr(z->im + at(I, c), SIZE[I->ty], I->be, r); }
            x[c] = r; fresh = !done[r]; done[r] = 1;
            if (r >= top_) top_ = r + 1;
            R[3] = last[v];
        }
        if (fresh) {
            if (j > 1 && j == n - 1) {
                R[1] = ROW(c0); kind = 0;
                if (n == 4) { R[2] = ROW(c0 + 1); kind = 3; }
                else if (n == 3 && (t = z->twin[c0]) != NONE && z->cn[t] == 3) {
                    uint32_t y = nx(z, t), w = nx(z, y);
                    if (y < c0 && w < c0 && t < c0 && same(z, a, ROW(t), ROW(c0 + 1)) && same(z, a, ROW(y), ROW(c0))) { R[2] = ROW(w); kind = 1; }
                }
            }
            if (x) for (k = 0; k < 4; k++) if (R[k] == r) R[k] = NONE;
            if (a->role == NRM) {
                int64_t pr[8][3];
                int best = 0;
                memcpy(pr[0], fn + (size_t)cf[c] * 3, 24);
                for (k = 0; k < 3; k++) unit(psum + (size_t)z->r2c[v] * 9 + k * 3, pr[k + 1]);
                fan(z, fn, ang, cf, c, 929887697, &pr[4]);   /* faces at less than 30 degrees, and 60 */
                fan(z, fn, ang, cf, c, ONE30 / 2, &pr[6]);
                for (k = 1; k < 8; k++) if (a->score[k] < a->score[best]) best = k;
                if (!x) { if (t1 != NONE) R[2] = t1; if (t2 != NONE) R[1] = t2; R[3] = last[v]; }
                row(z, a, r, R, kind, pr[best], 1);
                score(z, a, r, pr, 8);
            } else if (a->role == TAN || a->role == BIN) {
                if (!x) { if (t1 != NONE) R[2] = t1; if (t2 != NONE) R[1] = t2; R[3] = last[v]; }
                side(z, a, r, R, kind, S, ft, vt, c, f, v);
            } else row(z, a, r, R, kind, NULL, 1);
        }
        if (last[v] != r) { if (x) last2[v] = last[v]; last[v] = r; }
        if (j == n - 1) f++;
    }
#undef ROW
    if (x && !z->bad) {                                     /* rows that no corner names */
        uint32_t R[4] = {NONE, NONE, NONE, NONE};
        if (a->role == NRM || a->role == TAN || a->role == BIN) a->role = GEN;
        for (i = 0; i < a->n && !z->bad; i++) if (!done[i]) { row(z, a, i, R, 2, NULL, a->nc > 1); R[0] = i; }
        a->role = role;
    }
    free(last); free(last2); free(x); free(done);
    if (!z->bad) z->room += (size_t)z->nv * 4 + (x ? (size_t)z->nv * 4 + (size_t)z->nc * 4 + a->n : 0);
}

/* The corners that start an edge which no face before has: a list that FBX files hold, in this order */
static void edges(Z *z, Attr *a)
{
    uint32_t r, c = 0, h = 0, *cx = z->cx;
    for (r = 0; r < a->n && !z->bad; r++) {
        int64_t want = z->enc ? load(z, a, at(a, r)) : 0;
        while (c < z->nc && z->twin[c] < c) c++;
        cx[0] = hm(90, h & 255); cx[1] = hm(91, h & 3);
        h = h << 1 | (uint32_t)bit_(z, want == (int64_t)c, 2, S_FACE + 62);
        if (!(h & 1)) want = (int64_t)c + num(z, want - (int64_t)c, 60, (uint32_t)z->lastnb, 0, 0); else want = c;
        if (want < INT32_MIN || want > INT32_MAX) { z->bad = 1; break; }
        if (!z->enc) store(z, a, at(a, r), want, 0);
        if (want >= 0 && want < (int64_t)z->nc) c = (uint32_t)want + 1;
    }
}

/* ---- a mesh: numbers of vertex arrays, corner arrays and face lists; then those, positions first */

static void keep_(Src *S, Attr *a, const Attr *i, int corner)
{
    Src *s = a->role == NRM ? &S[0] : a->role == TAN ? &S[1] : a->role == UV && !S[2].a && a->nc > 1 && a->ty < I64 ? &S[2] : NULL;
    if (s) { s->a = a; s->i = i; s->corner = corner; }
}

static void mesh(Z *z)
{
    uint32_t nva = word(z), nca = word(z), ns = word(z), i, s, c, a = 3, b = 3, fi, R[4];
    Attr *A = NULL, *X = NULL;
    Seg *G = NULL;
    size_t keep = z->room, p;
    int64_t *sum = NULL, *psum = NULL, *fn = NULL, *ang = NULL, *ft = NULL, *vt = NULL;
    uint32_t *cf = NULL;
    Src S[3];                                               /* the last normals and tangents, and the first texture coordinates */
    int j;
    if (z->bad || !nva || nva > 256 || nca > 256 || ns > z->n / 3) { z->bad = 1; return; }
    A = (Attr *)take(z, (size_t)nva + nca, sizeof(Attr), 0); X = (Attr *)take(z, nca, sizeof(Attr), 0); G = (Seg *)take(z, ns, sizeof(Seg), 0);
    if (z->bad) goto done;
    z->nv = z->nf = z->nc = z->np = z->nord = z->ne = z->nfaces = z->lastr = z->hist = z->pat = z->maxr = 0; z->efree = NONE;
    memset(z->ah, 0, sizeof z->ah); memset(z->p1, 0, sizeof z->p1); memset(z->p2, 0, sizeof z->p2);
    for (i = 0; i < nva; i++) { if (!array(z, &A[i], i ? z->nv : 0)) goto done; if (!i) { z->nv = A[0].n; if (A[0].role != POS) z->bad = 1; } if (A[i].ixd || A[i].role > BIN) { z->bad = 1; goto done; } }
    for (s = 0; s < ns; s++) {                              /* type | big-endian << 4 | count size << 8, corners (0: they vary), faces, offset, gap */
        Seg *g = &G[s];
        uint32_t w = word(z);
        g->ty = (int)(w & 15); g->be = (int)(w >> 4 & 1); g->inv = (int)(w >> 5 & 1); g->cnt = (int)(w >> 8 & 7);
        g->arity = word(z); g->nf = word(z); g->off = word(z); g->gap = word(z);
        if (z->bad || w & ~0x73fu || g->ty < I8 || g->ty > U32 || g->cnt == 3 || g->cnt > 4 || (g->inv && (g->ty != I32 || g->cnt)) || (!g->arity && !g->cnt && !g->inv) || (g->arity && g->arity < 3) || g->arity > MAXC
            || !g->nf || g->nf > z->n / 3 || g->nf > z->n / 3 - z->nf || (g->off > z->n && g->off != NONE) || g->gap > z->n) { z->bad = 1; goto done; }
        z->nf += g->nf;
    }
    z->ar = (uint8_t *)take(z, z->nf, 1, 0);
    if (z->bad) goto done;
    begin(z, &A[0]);
    for (s = 0, fi = 0; s < ns; s++) {                      /* corners of each face, and where they are */
        Seg *g = &G[s];
        size_t sz = SIZE[g->ty];
        if (g->off == NONE) g->off = z->next;
        for (p = g->off, i = 0; i < g->nf; i++, fi++) {
            uint32_t v = g->arity;
            if (!v) {
                if (z->enc && g->inv && p <= z->n) while (v <= MAXC && (size_t)v * 4 + 4 <= z->n - p && !(rd(z->im + p + (size_t)v++ * 4, 4, g->be) >> 31)) {}
                else if (z->enc) { if (p > z->n || (size_t)g->cnt > z->n - p) { z->bad = 1; goto done; } v = (uint32_t)rd(z->im + p, g->cnt, g->be); }
                if (z->enc && (v < 3 || v > MAXC)) { z->bad = 1; goto done; }
                z->cx[0] = hm(60, a); z->cx[1] = hm(z->cx[0], b);
                if (bit_(z, v == a, 2, S_FACE + 61)) v = a; else v = (uint32_t)((int64_t)a + num(z, (int64_t)v - (int64_t)a, 56, a < 9 ? a : 9, 0, 0));
                b = a; a = v;
                if (z->bad || v < 3 || v > MAXC) { z->bad = 1; goto done; }
            }
            z->ar[fi] = (uint8_t)v; z->nc += v;
            if (!claim(z, p, (size_t)g->cnt + v * sz)) goto done;
            if (z->enc && g->cnt && rd(z->im + p, g->cnt, g->be) != v) { z->bad = 1; goto done; }
            if (!z->enc && g->cnt) wr(z->im + p, g->cnt, g->be, v);
            p += (size_t)g->cnt + v * sz + g->gap;
        }
        z->next = p;
    }
    for (i = 0; i < nca; i++) {
        Attr *C = &A[nva + i], *I = &X[i];
        if (!z->nc || !array(z, C, 0) || C->role == POS || C->role == TRK || C->role == QUA || (!C->ixd && C->role != EDG && C->n != z->nc)) { z->bad = 1; goto done; }
        if (C->ixd && (!array(z, I, z->nc) || I->ixd || I->role != GEN || I->nc != 1 || I->ty < I8 || I->ty > U32)) { z->bad = 1; goto done; }
    }
    z->ref = (uint32_t *)take(z, z->nv, 20, 255); z->order = (uint32_t *)take(z, z->nv, 4, 0); z->r2c = (uint32_t *)take(z, z->nv, 4, 255);
    if (z->bad) goto done;
    if (z->nf) {
        z->ix = (uint32_t *)take(z, z->nc, 4, 0); z->twin = (uint32_t *)take(z, z->nc, 4, 255); z->cj = (uint8_t *)take(z, z->nc, 1, 0); z->cn = (uint8_t *)take(z, z->nc, 1, 0);
        z->c2r = (uint32_t *)take(z, z->nv, 4, 0); z->prev = (uint32_t *)take(z, z->nv, 4, 255); z->eo = (uint32_t *)take(z, z->nv, 4, 255); z->ei = (uint32_t *)take(z, z->nv, 4, 255);
        z->emax = (uint32_t)(z->n / 16 + 1024); z->ecap = 1024;
        if (z->room < (size_t)z->emax * sizeof(Edge)) z->bad = 1; else z->room -= (size_t)z->emax * sizeof(Edge);
        z->e = (Edge *)malloc(z->ecap * sizeof(Edge));
        if (!z->e) z->bad = z->nomem = 1;
        if (z->enc && !z->bad) weld(z, &A[0]);
        if (z->bad) goto done;
        for (s = 0, c = fi = 0; s < ns; s++) {
            Seg *g = &G[s];
            size_t sz = SIZE[g->ty];
            for (p = g->off, i = 0; i < g->nf; i++, fi++) {
                int n = z->ar[fi];
                p += (size_t)g->cnt;
                for (j = 0; j < n; j++) {
                    z->cj[c + (uint32_t)j] = (uint8_t)j; z->cn[c + (uint32_t)j] = (uint8_t)n;
                    if (z->enc) { uint64_t v = rd(z->im + p + (size_t)j * sz, (int)sz, g->be); if (g->inv && j == n - 1) v ^= 0xffffffffu; if (v >= z->nv) { z->bad = 1; goto done; } z->ix[c + (uint32_t)j] = (uint32_t)v; }
                }
                face(z, &A[0], c, n);
                if (z->bad) goto done;
                if (!z->enc) for (j = 0; j < n; j++) {
                    uint32_t v = z->ix[c + (uint32_t)j];
                    if (sz < 4 && v >> (8 * sz)) { z->bad = 1; goto done; }
                    wr(z->im + p + (size_t)j * sz, (int)sz, g->be, g->inv && j == n - 1 ? ~v : v);
                }
                c += (uint32_t)n; p += (size_t)n * sz + g->gap;
            }
        }
    }
    free(z->canon); free(z->seenc); free(z->eo); free(z->ei); free(z->c2r); free(z->prev); free(z->e);
    z->canon = z->seenc = z->eo = z->ei = z->c2r = z->prev = NULL; z->e = NULL;
    R[0] = R[1] = R[2] = R[3] = NONE;
    for (i = 0; i < z->nv && !z->bad; i++) {                /* (a vertex that no face uses has no reference yet) */
        if (z->ref[(size_t)i * 5 + 4] != NONE) { if (!z->nf) R[0] = i; continue; }
        row(z, &A[0], i, R, 2, NULL, 0); touch(z, i, R, 2);
        R[2] = R[1]; R[1] = R[0]; R[0] = i;
    }
    memset(S, 0, sizeof S);
    for (s = 1; s < nva && !z->bad; s++) {
        begin(z, &A[s]);
        if (A[s].role == TAN && S[2].a && !ft && z->nf) {
            ft = (int64_t *)take(z, z->nf, 24, 0); vt = (int64_t *)take(z, z->nv, 24, 0);
            if (z->bad) break;
            tangents(z, &A[0], &S[2], ft, vt);
        }
        if (A[s].role == NRM && z->nf) {
            if (!sum) {
                sum = (int64_t *)take(z, z->nv, 72, 0); psum = (int64_t *)take(z, z->np, 72, 0);
                if (z->bad) break;
                sums(z, &A[0], sum, psum, NULL, NULL);
            }
            normals(z, &A[s], sum, psum);
        } else if (A[s].role == TAN || A[s].role == BIN) for (i = 0; i < z->nord && !z->bad; i++) { uint32_t v = z->order[i], *r = z->ref + (size_t)v * 5; side(z, &A[s], v, r, r[4], S, ft, vt, NONE, NONE, v); }
        else for (i = 0; i < z->nord && !z->bad; i++) { uint32_t v = z->order[i], *r = z->ref + (size_t)v * 5; row(z, &A[s], v, r, r[4], NULL, A[s].nc > 1); }
        keep_(S, &A[s], NULL, 0);
    }
    for (s = 0; s < nca && !z->bad; s++) {
        Attr *C = &A[nva + s];
        if (C->role == NRM && !fn) {
            fn = (int64_t *)take(z, z->nf, 24, 0); ang = (int64_t *)take(z, z->nc, 8, 0); cf = (uint32_t *)take(z, z->nc, 4, 0);
            if (z->bad) break;
            for (i = 0, c = 0; i < z->nc; i++) { cf[i] = c; if (z->cj[i] + 1 == z->cn[i]) c++; }
            if (!sum) { sum = (int64_t *)take(z, z->nv, 72, 0); psum = (int64_t *)take(z, z->np, 72, 0); }
            else { memset(sum, 0, (size_t)z->nv * 72); memset(psum, 0, (size_t)z->np * 72); }
            if (z->bad) break;
            sums(z, &A[0], sum, psum, fn, ang);                     /* from here on, twins know each other */
            for (i = 0; i < z->nc; i++) if (z->twin[i] < i) z->twin[z->twin[i]] = i;
        }
        if (C->role == TAN && S[2].a && !ft) {
            ft = (int64_t *)take(z, z->nf, 24, 0); vt = (int64_t *)take(z, z->nv, 24, 0);
            if (z->bad) break;
            tangents(z, &A[0], &S[2], ft, vt);
        }
        if (C->role == EDG) { edges(z, C); continue; }
        corners(z, C, C->ixd ? &X[s] : NULL, fn, ang, cf, psum, S, ft, vt);
        keep_(S, C, C->ixd ? &X[s] : NULL, 1);
    }
done:
    free(A); free(X); free(G); free(sum); free(psum); free(fn); free(ang); free(cf); free(ft); free(vt);
    free(z->ar); free(z->ix); free(z->twin); free(z->ref); free(z->order); free(z->cj); free(z->cn); free(z->r2c);
    free(z->canon); free(z->seenc); free(z->eo); free(z->ei); free(z->c2r); free(z->prev); free(z->e);
    z->ar = z->cj = z->cn = NULL; z->ix = z->twin = z->ref = z->order = z->r2c = z->canon = z->seenc = z->eo = z->ei = z->c2r = z->prev = NULL; z->e = NULL;
    z->room = keep;
}

/* ---- both directions */

static void body(Z *z)
{
    while (z->lp < z->nlay && !z->bad) {
        uint32_t k = word(z);
        Attr a;
        if (k == 0) { if (array(z, &a, 0) && !a.ixd) { if (a.role == TRK || a.role == QUA) track(z, &a); else { if (a.role == NRM || a.role > COL) a.role = GEN; table(z, &a); } } else z->bad = 1; }
        else if (k == 1) mesh(z);
        else z->bad = 1;
    }
}

static void z_free(Z *z)
{
    if (!z) return;
    free(z->t); free(z->seen); free(z->fol); free(z->used); free(z);
}

static Z *z_new(int enc, size_t n, const uint8_t *lay, size_t nlay)
{
    Z *z = (Z *)calloc(1, sizeof(Z));
    int i, j, pi = 0, b = bitlen(n / 24) + 2;
    if (!z) return NULL;
    z->enc = enc; z->n = n; z->lay = lay; z->nlay = nlay; z->room = 12 * n + (1 << 20);
    for (i = -2047; i <= 2047; i++) {                       /* stretch = inverse of squash */
        int v = squash(i);
        for (j = pi; j <= v; j++) z->stretch[j] = (int16_t)i;
        pi = v + 1;
    }
    for (j = pi; j < 4096; j++) z->stretch[j] = 2047;
    for (i = 0; i < 1024; i++) z->dt[i] = 131072u / (2u * (uint32_t)i + 3u);
    for (i = 0; i < NSETS; i++) for (j = 0; j < NIN - 1; j++) z->w[i][j] = 20000;
    z->tbits = b < 14 ? 14 : b > 22 ? 22 : b; z->pbits = z->tbits - 2;
    z->x2 = 0xffffffffu;
    z->t = (uint32_t *)malloc((size_t)4 << z->tbits); z->seen = (int64_t *)calloc((size_t)3 << z->pbits, sizeof(int64_t));
    z->fol = (uint32_t *)malloc((size_t)4 << 16); z->used = (uint8_t *)calloc(n + 1, 1);
    if (!z->t || !z->seen || !z->fol || !z->used) { z_free(z); return NULL; }
    for (i = 0; i < 1 << z->tbits; i++) z->t[i] = P_INIT;
    return z;
}

int vulp_mesh_encode(const uint8_t *in, size_t n, const uint8_t *lay, size_t nlay, uint8_t *out, size_t cap, size_t *out_len, uint8_t *rest, size_t *rest_len)
{
    Z *z;
    size_t i, m = 0;
    int rc, k;
    if (n > VULP_MESH_MAXRAW || nlay > n + 1024) return VULP_E_PARAM;
    z = z_new(1, n, lay, nlay);
    if (!z) return VULP_E_NOMEM;
    z->im = (uint8_t *)in;                                  /* never written to by the encoder */
    z->out = out; z->cap = cap;
    body(z);
    for (k = 0; k < 4 && !z->bad; k++) {
        if (z->ip >= cap) { z->bad = 1; break; }
        out[z->ip++] = (uint8_t)(z->x1 >> 24); z->x1 <<= 8;
    }
    if (!z->bad) for (i = 0; i < n; i++) if (!z->used[i]) rest[m++] = in[i];
    rc = z->nomem ? VULP_E_NOMEM : z->bad ? VULP_E_SPACE : VULP_OK;
    *out_len = z->ip; *rest_len = m;
    z_free(z);
    return rc;
}

int vulp_mesh_decode(const uint8_t *in, size_t in_len, const uint8_t *lay, size_t nlay, const uint8_t *rest, size_t nrest, uint8_t *out, size_t n)
{
    Z *z;
    size_t i, m = 0;
    int rc, k;
    if (n > VULP_MESH_MAXRAW || nlay > n + 1024 || nrest > n || in_len < 4) return VULP_E_CORRUPT;
    z = z_new(0, n, lay, nlay);
    if (!z) return VULP_E_NOMEM;
    memset(out, 0, n);
    z->im = out; z->in = in; z->cap = in_len;
    for (k = 0; k < 4; k++) z->x = z->x << 8 | in[z->ip++];
    body(z);
    if (z->ip != in_len) z->bad = 1;
    for (i = 0; i < n && !z->bad; i++) if (!z->used[i]) { if (m < nrest) out[i] = rest[m++]; else z->bad = 1; }
    if (m != nrest) z->bad = 1;
    rc = z->nomem ? VULP_E_NOMEM : z->bad ? VULP_E_CORRUPT : VULP_OK;
    z_free(z);
    return rc;
}
