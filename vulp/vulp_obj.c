/* Copyright (C) 2025 TG11  -  AGPL-3.0-or-later (see LICENSE)
 *
 * vulp-obj (coder 5): meshes written as text, Wavefront OBJ. Integer arithmetic only (vulp.h).
 *
 * The file is split into lines. A line that holds a vertex (v), texture coordinate (vt), normal (vn), face (f) or
 * line through vertices (l) is stored as a template (the line with its numbers cut out) and numbers; any other line is a template without numbers.
 * The payload is a 26-byte header and one arithmetic-coded stream, which codes, in this order:
 *   1. the template of every line, and the text of a template when it is first used;
 *   2. the faces. Each corner names a vertex the way vulp-stl does (new, or one of a short list of guesses, or a
 *      number), then its texture coordinate and normal, guessed from the face across the edge. The position of a new
 *      vertex and the value of a new texture coordinate follow at once, predicted from the corners already known;
 *   3. vertices and texture coordinates no face uses, and extra columns (vertex colours), in file order;
 *   4. the normals, predicted from the finished shape.
 *
 * In a 3MF model (syntax 1, for vulp-3mf) the rows are <vertex x="" y="" z=""/> and <triangle v1="" v2="" v3=""/> tags.
 * Their numbers are the first three quoted values, and vertices are counted from 0 again in each mesh: a mesh starts at
 * the first vertex after a triangle.
 *
 * Vertices with equal positions are treated as one point ("canonical" vertex) with several numbers.
 *
 * Numbers: each kind of row has one number format (Fmt), and a number is stored as an integer s:
 *   FIXED  dec digits after the point, the last pad of them always 0: s = value * 10^(dec - pad)
 *   FREE   at most dec digits after the point and no trailing zeros: s = value * 10^dec
 *   F32    the text is a printed f32: s is its bit pattern, made monotonic
 * A number the format cannot reproduce exactly is an exception, stored as text.
 *
 * As in vulp_stl.c, one set of routines both encodes and decodes: bit_() codes the bit it is given, or ignores it and
 * returns the decoded one. The parser and the choice of formats are the encoder's own business. vulp_ref.py has a
 * transcription of the decoder.
 *
 * Bounds: line and number counts are checked against the size of the output before anything is allocated for them,
 * the number of templates and of open edges is limited, and every list walk stops after WALK steps.
 */
#include <stdlib.h>
#include <string.h>
#include "vulp.h"

#define NIN 7                       /* mixer inputs: six contexts and a bias */
#define NSETS 3640                  /* mixer weight sets, chosen by the kind of decision */
#define WALK 64
#define PROBES 4096                 /* encoder: longest search in a hash table. Only a file made to collide needs more; it is refused */
#define NONE 0xFFFFFFFFu
#define LIM ((int64_t)1000000000000000000)       /* largest |s| */
#define F32_LIM 0x7f7fffff
#define P_INIT (1u << 31)
#define MAXC VULP_OBJ_MAXCORNERS
#define MAXNC 8                     /* numbers per row */
#define MAXTOK 64                   /* longest number, in characters */
#define HEAD 26
#define ONE30 ((int64_t)1 << 30)
#define TBLK 1024                   /* templates per block of memory */
#define MAXTPL(n) ((n) / 3 + 65792)     /* most different templates in n bytes: 256 + 65536 of one and two bytes, the rest longer */

enum { FIXED, FREE, F32 };          /* Fmt.kind */
enum { LIT, ROWV, ROWT, ROWN, ROWF, ROWL };     /* what a template is: ROWF a face, ROWL a line through vertices */
enum { EXC = 1, NEG0 = 2 };         /* flags of a number: exception; written as -0 */
#define PRINT_F 0                   /* Fmt.prt for F32: %f, 1..17 %.<n>g, SHORTEST the shortest text for an f64 */
#define SHORTEST 18

static inline int64_t asr64(int64_t x, int k) { return x >= 0 ? x >> k : ~((~x) >> k); }   /* floor(x / 2^k) */
static inline int32_t asr32(int32_t x, int k) { return x >= 0 ? x >> k : ~((~x) >> k); }
static inline int64_t abs64(int64_t x) { return x < 0 ? -x : x; }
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

static const int64_t P10[19] = {1, 10, 100, 1000, 10000, 100000, 1000000, 10000000, 100000000, 1000000000,
    10000000000, 100000000000, 1000000000000, 10000000000000, 100000000000000, 1000000000000000,
    10000000000000000, 100000000000000000, 1000000000000000000};

typedef struct { int kind, dec, pad, prt, pt0; } Fmt;           /* pt0: whole numbers are written with ".0" */
typedef struct {                    /* the rows of one kind: 0 positions, 1 texture coordinates, 2 normals, 3 extra columns of v */
    Fmt f; int nc; uint32_t n;
    int64_t *s; uint8_t *fl, *done; /* an exception's s is where its text is: offset << 8 | length */
    uint32_t eq[MAXNC], kh, pc; int64_t pv[2], ps[3]; int nbh[MAXNC], eh[MAXNC], dh[MAXNC];
} Group;
typedef struct { uint32_t off, len, type : 3, nn : 10, nc : 10, k : 2, tx : 1, nx : 2, rel : 1; } Tpl;     /* small: a file can have one per line */
                                    /* nn numbers; nc corners of k numbers; tx, nx: where vt and vn are; rel: counted back from the last row */
typedef struct { uint32_t to, from, third, onext, oprev, inext, iprev, at[2][3]; } Edge;    /* at: vt/vn at to, from, third */

typedef struct {
    int enc, bad, nomem, syntax; size_t n;
    /* arithmetic coder and decisions */
    uint32_t x1, x2, x; uint8_t *out; const uint8_t *in; size_t ip, cap;
    int16_t stretch[4096]; uint32_t dt[1024];
    int tbits, pbits; uint32_t *t; int32_t w[NSETS][NIN]; uint32_t cx[6]; int lastnb;
    /* lines */
    const uint8_t *src; uint8_t *txt; size_t ntxt, ctxt, room;  /* src: the text s and off point into (encoder: the file) */
    Tpl **tpl; uint32_t ntpl, ctpl, *rec, nrec, crec;
    /* mesh */
    Group g[4]; int welded, rawn;   /* welded: no two vertices are equal; rawn: normals are not unit vectors */
    uint32_t *f; size_t nf, cf;     /* face numbers in file order, from 0 */
    uint32_t *c2r, *r2c, *eo, *ei, *at[2], nv;                  /* canonical vertices: nv so far */
    uint32_t *canon, *seenc;        /* encoder: vertex -> first equal one -> canonical number */
    Edge *e; uint32_t ne, ecap, emax, efree;
    int64_t *seen;
    uint32_t p1[3], p2[3], np, lastl, hist, pat, maxr[3], ah[3], lastat[2], lastuv;
} Z;

static inline Tpl *tplat(const Z *z, uint32_t i) { return &z->tpl[i / TBLK][i % TBLK]; }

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

/* Signed integer: bit length (0..61), sign, then the bits below the leading one. id: the kind of number, below 42 */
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
    if (nb > 61) { z->bad = 1; nb = 0; }
    z->lastnb = nb;
    if (!nb) return 0;
    k = hm(id, 0x5000);
    cx[0] = k; cx[1] = hm(k, (uint32_t)nb); cx[2] = hm(k, a + 1); cx[3] = hm(k, c + 0x2000);
    neg = bit_(z, neg, 4, 2700 + (int)id);
    for (i = nb - 2; i >= 0; i--) {
        int t = nb - 2 - i, bit = (int)((m >> i) & 1);
        cx[0] = k = hm(hm(id, 0x6000 + (uint32_t)nb), (uint32_t)i);
        if (t < 4) {
            cx[1] = hm(k, (uint32_t)r); cx[2] = hm(cx[1], (uint32_t)neg); cx[3] = hm(cx[1], a);
            bit = bit_(z, bit, 4, 2750 + t);
        } else bit = bit_(z, bit, 1, 2760 + (i < 40 ? i : 40));
        r = r * 2 + (uint64_t)bit;
    }
    return neg ? -(int64_t)r : (int64_t)r;
}

/* Text: its length, then its bytes, each after the three before it. kind: 0 a template, 1 a number. Returns where it
 * is in z->src. The decoder never holds more than two bytes of text per byte of output
 * (a number in the text, and its mark in a template). */
static size_t text(Z *z, size_t off, uint32_t *len, int kind)
{
    int64_t n = num(z, *len, 41, (uint32_t)kind, 0, 0);
    uint32_t b1 = 0, b2 = 0, b3 = 0, *cx = z->cx;
    size_t i;
    if (z->bad || n < 1 || (kind && n > MAXTOK) || (!z->enc && (uint64_t)n > 2 * z->n - z->ntxt)) { z->bad = 1; *len = 0; return 0; }
    if (!z->enc) {
        off = z->ntxt;
        if (off + (size_t)n > z->ctxt) {
            size_t c = (off + (size_t)n) / 2 * 3 + 64;
            uint8_t *q;
            if (c > 2 * z->n) c = 2 * z->n;
            q = (uint8_t *)realloc(z->txt, c);
            if (!q) { z->bad = z->nomem = 1; *len = 0; return 0; }
            z->src = z->txt = q; z->ctxt = c;
        }
        z->ntxt += (size_t)n;
        if (kind) {                                         /* the template has paid for one character */
            if ((size_t)n - 1 > z->room) { z->bad = 1; *len = 0; return 0; }
            z->room -= (size_t)n - 1;
        }
    }
    for (i = 0; i < (size_t)n && !z->bad; i++) {
        int c = z->enc ? z->src[off + i] : 0, node = 1, k;
        if (z->enc && z->txt && !kind) c = z->txt[off + i];
        for (k = 7; k >= 0; k--) {
            cx[0] = hm(90 + (uint32_t)kind, (uint32_t)node); cx[1] = hm(cx[0], b1); cx[2] = hm(cx[1], b2); cx[3] = hm(cx[2], b3);
            cx[4] = hm(hm(cx[0], i < 255 ? (uint32_t)i : 255), 0x300);
            node = node * 2 + bit_(z, (c >> k) & 1, 5, 3620 + (k == 7));
        }
        b3 = b2; b2 = b1; b1 = (uint32_t)node & 255;
        if (!z->enc) z->txt[off + i] = (uint8_t)node;
    }
    *len = (uint32_t)n;
    return off;
}

/* ---- numbers as text */

static int64_t ord(uint32_t b) { return b >> 31 ? -(int64_t)(b & 0x7fffffff) : (int64_t)b; }     /* monotonic; -0 -> 0 */

static int put_dec(char *o, int64_t s, int dec, int strip, int pt0, int neg0)
{
    char b[24], *p = o;
    uint64_t a = (uint64_t)abs64(s);
    int n = 0;
    if (s < 0 || (neg0 && !s)) *p++ = '-';
    if (strip) { if (!a) dec = 0; while (dec > 0 && a % 10 == 0) { a /= 10; dec--; } }
    do { b[n++] = (char)('0' + a % 10); a /= 10; } while (a);
    while (n <= dec) b[n++] = '0';
    while (n > 0) { if (n == dec) *p++ = '.'; *p++ = b[--n]; }
    if (pt0 && !dec) { *p++ = '.'; *p++ = '0'; }
    return (int)(p - o);
}

/* Print an f32 exactly as C or a scripting language would; 0: it would need an exponent, or is out of range. The value
 * is I + F / 2^fb, whose decimal digits come out one by one without rounding. */
static int put_f32(char *o, uint32_t b, int prt, int pt0)
{
    int fb = 150 - (int)((b >> 23) & 255), nd = 0, dot, q, up, i, start, sig;
    uint64_t m = (b & 0x7fffff) | 0x800000, I, F, half;
    char d[64], *p = o;
    if (b >> 31) *p++ = '-';
    if (!(b & 0x7fffffff)) {
        *p++ = '0';
        if (prt == PRINT_F) { memcpy(p, ".000000", 7); p += 7; }
        else if (pt0) { *p++ = '.'; *p++ = '0'; }
        return (int)(p - o);
    }
    if (!(b & 0x7f800000)) m &= 0x7fffff;
    if (fb < -16) return 0;                                 /* 2^40 and more */
    if (fb <= 0) { I = m << -fb; F = 0; fb = 1; }
    else if (fb > 60) { if (prt != PRINT_F) return 0; I = F = 0; fb = 1; }
    else { I = m >> fb; F = m & (((uint64_t)1 << fb) - 1); }
    if (prt != PRINT_F && !I && fb > 37) return 0;          /* below 2^-14: %g writes an exponent */
    half = (uint64_t)1 << (fb - 1);
    d[nd++] = 0;                                            /* room for a carry */
    if (I) { char r[24]; int k = 0; while (I) { r[k++] = (char)(I % 10); I /= 10; } while (k) d[nd++] = r[--k]; }
    dot = nd; sig = nd - 1;                                 /* digits before the point; significant digits so far */
    if (prt != PRINT_F && prt != SHORTEST && sig > prt) return 0;
    for (q = 0;; q++) {                                     /* q digits after the point are out, F is what is left */
        if (prt == PRINT_F ? q == 6 : prt != SHORTEST && sig == prt) break;
        if (prt == SHORTEST) {                              /* closer than half a unit of the f64? 10^q / 2^30, as 5^q / 2^(30-q) */
            uint64_t p5 = 1, er = F > half ? 2 * half - F : F;
            for (i = 0; i < q; i++) p5 *= 5;
            if (sig && er <= (p5 - 1) >> (30 - q)) break;
            if (q == 26) return 0;
        }
        F *= 10; d[nd] = (char)(F >> fb); F &= 2 * half - 1;
        if (sig || d[nd]) sig++;
        nd++;
        if (nd > 60) return 0;
    }
    up = F > half || (F == half && (d[nd - 1] & 1));
    for (i = nd - 1; up; i--) { if (++d[i] == 10) d[i] = 0; else up = 0; }
    if (prt != PRINT_F) {
        if (prt != SHORTEST && dot - 1 == prt && d[0]) return 0;        /* rounded up to 10^prt: an exponent */
        while (nd > dot && !d[nd - 1]) nd--;
    }
    start = d[0] ? 0 : 1;
    if (start == dot) *p++ = '0';
    for (i = start; i < nd; i++) { if (i == dot) *p++ = '.'; *p++ = (char)('0' + d[i]); }
    if (pt0 && nd == dot) { *p++ = '.'; *p++ = '0'; }
    return (int)(p - o);
}

/* The text of number i of group g, at most MAXTOK characters; 0 only for an f32 the format cannot print */
static int put_num(const Z *z, const Group *g, size_t i, char *o)
{
    const Fmt *f = &g->f;
    int64_t s = g->s[i];
    int neg0 = g->fl[i] & NEG0, n, k;
    if (g->fl[i] & EXC) { memcpy(o, z->src + (s >> 8), (size_t)(s & 255)); return (int)(s & 255); }
    if (f->kind == F32) return put_f32(o, s < 0 ? 0x80000000u | (uint32_t)-s : (uint32_t)s | (neg0 ? 0x80000000u : 0), f->prt, f->pt0);
    if (f->kind == FREE) return put_dec(o, s, f->dec, 1, f->pt0, neg0);
    n = put_dec(o, s, f->dec - f->pad, 0, 0, neg0);
    if (f->pad && f->pad == f->dec) o[n++] = '.';
    for (k = 0; k < f->pad; k++) o[n++] = '0';
    return n;
}

static int64_t val(const Group *g, size_t i) { return g->fl[i] & EXC ? 0 : g->s[i]; }

/* ---- values */

/* digits after the point that a FREE number does without; m: the prediction or another number of similar size */
static int spare(Z *z, const Group *g, int64_t v, uint32_t salt, int64_t m, uint32_t last, uint32_t i, int ms)
{
    int d = 0, nd = 1, b, pm = bitlen((uint64_t)abs64(m));
    uint32_t *cx = z->cx;
    if (z->enc) { if (!v) d = g->f.dec; else while (d < g->f.dec && v % 10 == 0) { v /= 10; d++; } }
    for (b = 4; b >= 0; b--) {
        uint32_t h = hm(salt, (uint32_t)nd);
        cx[0] = h; cx[1] = hm(h, (uint32_t)pm); cx[2] = hm(h, last + 100); cx[3] = hm(cx[1], i); cx[4] = hm(cx[2], i);
        nd = nd * 2 + bit_(z, (d >> b) & 1, 5, ms + nd);
    }
    d = nd & 31;
    if (d > g->f.dec) { z->bad = 1; d = 0; }
    return d;
}

static int64_t div_round(int64_t v, int64_t u) { return (v >= 0 ? v + u / 2 : v - u / 2) / u; }

/* Number i of a row of group gi, number at in its arrays. alt: values it often equals, p: the prediction,
 * kind: 0..3, how p was made */
static void value(Z *z, int gi, size_t at, int i, const int64_t *alt, int64_t p, int kind)
{
    Group *g = &z->g[gi];
    int S = 2900 + (gi == 3 ? 2 : gi) * 100, k, hit = 0, sh = 32 - z->pbits;
    uint32_t salt = (uint32_t)gi * 0x1357u, *cx = z->cx, h, h1, h2, h3, ui = (uint32_t)i, uk = (uint32_t)kind;
    int64_t want = z->enc ? val(g, at) : 0, x = 0, a = alt[0], limit = g->f.kind == F32 ? F32_LIM : LIM, cv[3];
    int fl = z->enc ? g->fl[at] : 0;
    cx[0] = hm(30 + salt, ui); cx[1] = hm(cx[0], (uint32_t)g->eh[i]);
    k = bit_(z, fl & EXC, 2, S);
    g->eh[i] = (g->eh[i] * 2 + k) & 15;
    if (k) {
        uint32_t len = z->enc ? (uint32_t)(g->s[at] & 255) : 0;
        size_t off = text(z, z->enc ? (size_t)(g->s[at] >> 8) : 0, &len, 1);
        g->s[at] = (int64_t)off << 8 | len; g->fl[at] = EXC; g->eq[i] <<= 2;
        return;
    }
    for (k = 0; k < 3 && !hit; k++) {                       /* same as a neighbour's? */
        if ((k > 0 && alt[k] == alt[0]) || (k > 1 && alt[k] == alt[1])) continue;
        h = hm(hm(7 + salt, (uint32_t)k), uk);
        cx[0] = hm(h, ui); cx[1] = hm(h, g->eq[i] & 0xff); cx[2] = hm(cx[0], g->pc); cx[3] = hm(hm(h, g->eq[i] & 15), g->pc);
        hit = bit_(z, want == alt[k], 4, S + 10 + k * 8 + i);
        if (hit) { x = alt[k]; g->pc = (g->pc * 4 + (uint32_t)k + 1) & 255; g->eq[i] = g->eq[i] << 2 | (uint32_t)(k + 1); }
    }
    if (!hit) { g->pc = g->pc * 4 & 255; g->eq[i] <<= 2; }
    /* what followed the last two values; what step followed the last three steps; what followed this neighbour */
    h1 = hm(hm(ui + salt, h64(g->pv[0])), h64(g->pv[1])) >> sh;
    h2 = (hm(hm(hm(ui + salt, h64(g->ps[0])), h64(g->ps[1])), h64(g->ps[2])) >> sh) + (1u << z->pbits);
    h3 = (hm(hm(ui + salt, h64(a)), 7) >> sh) + (2u << z->pbits);
    if (!hit) {
        cv[0] = z->seen[h1]; cv[1] = a + z->seen[h2]; cv[2] = z->seen[h3];
        for (k = 0; k < 3 && !hit; k++) {
            if ((k > 0 && cv[k] == cv[0]) || (k > 1 && cv[k] == cv[1])) continue;
            h = hm(17 + salt, (uint32_t)k);
            cx[0] = hm(h, ui); cx[1] = hm(h, g->kh & 0xff); cx[2] = hm(cx[0], g->kh & 0xfff); cx[3] = hm(hm(h, g->pc), g->kh & 15);
            hit = bit_(z, want == cv[k], 4, S + 40 + k * 8 + i);
            if (hit) { x = cv[k]; g->kh = g->kh << 2 | (uint32_t)(k + 1); }
        }
    }
    if (!hit) {
        int64_t u = 1, q = p;
        int dd = 0;
        g->kh <<= 2;
        if (g->f.kind == FREE) {
            g->dh[i] = dd = spare(z, g, want, 41 + salt, p, (uint32_t)g->dh[i], ui, S + 65);
            u = P10[dd]; q = div_round(p, u);
        }
        x = q + num(z, want / u - q, 8 + (uint32_t)(gi == 3 ? 2 : gi) * 9 + (uint32_t)(kind > 2 ? 2 : kind) * 3 + (uint32_t)(i > 2 ? 2 : i),
                    (uint32_t)g->nbh[i], i ? (uint32_t)g->nbh[i - 1] : 64, (uint32_t)((dd > 3 ? 3 : dd) * 2 + (kind == 1)));
        g->nbh[i] = z->lastnb;
        if (abs64(x) > limit / u) { z->bad = 1; x = 0; }
        x *= u;
    }
    if (abs64(x) > limit) { z->bad = 1; x = 0; }
    z->seen[h1] = x; z->seen[h2] = x - a; z->seen[h3] = x;
    g->pv[1] = g->pv[0]; g->pv[0] = x; g->ps[2] = g->ps[1]; g->ps[1] = g->ps[0]; g->ps[0] = x - a;
    fl = z->enc ? fl : 0;
    if (!x) { cx[0] = hm(11 + salt, ui); cx[1] = hm(cx[0], g->pc); fl = bit_(z, fl == NEG0, 2, S + 5) ? NEG0 : 0; }
    if (!z->enc) { g->s[at] = x; g->fl[at] = (uint8_t)fl; }
}

/* Row r of group gi, predicted from rows A, B, C (or NONE). kind: 0 halfway between A and B, 1 across the edge A-B from
 * C, 2 at A, 3 the fourth corner of the parallelogram A C B */
static void row(Z *z, int gi, uint32_t r, uint32_t A, uint32_t B, uint32_t C, int kind)
{
    Group *g = &z->g[gi];
    size_t nc = (size_t)g->nc;
    int i;
    g->pc = 0;
    for (i = 0; i < g->nc && !z->bad; i++) {
        int64_t alt[3], p;
        alt[0] = A != NONE ? val(g, A * nc + (size_t)i) : 0;
        alt[1] = B != NONE ? val(g, B * nc + (size_t)i) : alt[0];
        alt[2] = C != NONE ? val(g, C * nc + (size_t)i) : alt[1];
        p = alt[0];
        if (kind == 0) p = asr64(alt[0] + alt[1], 1);
        if (kind == 1) p = alt[0] + alt[1] - alt[2] - asr64(alt[0] + alt[1] - 2 * alt[2], 3);       /* damped */
        if (kind == 3) p = alt[0] + alt[1] - alt[2];
        if (abs64(p) > LIM) p = alt[0];
        value(z, gi, r * nc + (size_t)i, i, alt, p, kind);
    }
    g->done[r] = 1;
}

/* ---- open edges, as in vulp_stl.c */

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

static Edge *eopen(Z *z, uint32_t from, uint32_t to, uint32_t third)        /* NULL when emax edges are open */
{
    uint32_t i = z->efree;
    Edge *d;
    if (i != NONE) z->efree = z->e[i].onext;
    else {
        if (z->ne == z->emax) return NULL;
        if (z->ne == z->ecap) {
            uint32_t c = z->ecap * 2 < z->emax ? z->ecap * 2 : z->emax;
            Edge *q = (Edge *)realloc(z->e, (size_t)c * sizeof(Edge));
            if (!q) { z->bad = z->nomem = 1; return NULL; }
            z->e = q; z->ecap = c;
        }
        i = z->ne++;
    }
    d = &z->e[i];
    d->from = from; d->to = to; d->third = third;
    d->oprev = d->iprev = NONE; d->onext = z->eo[from]; d->inext = z->ei[to];
    if (d->onext != NONE) z->e[d->onext].oprev = i;
    if (d->inext != NONE) z->e[d->inext].iprev = i;
    z->eo[from] = i; z->ei[to] = i;
    return d;
}

/* ---- faces */

typedef struct { uint32_t id[16]; int typ[16], n; } Cand;

static void cand(const Z *z, Cand *c, uint32_t id, int typ)
{
    int i;
    if (id >= z->nv || c->n >= 16) return;
    for (i = 0; i < c->n; i++) if (c->id[i] == id) return;
    c->id[c->n] = id; c->typ[c->n++] = typ;
}

/* Row number for a corner, below lim: one of nc guesses cd (of types ct), or a distance from `from`. gi: which rows */
static uint32_t rowno(Z *z, int gi, uint32_t want, const uint32_t *cd, const int *ct, int nc, uint32_t from, uint32_t lim, uint32_t ctx)
{
    uint32_t *cx = z->cx, tried[8], h;
    int nt = 0, k, i;
    int64_t d;
    for (k = 0; k < nc; k++) {
        if (cd[k] >= lim) continue;
        for (i = 0; i < nt && tried[i] != cd[k]; i++) { }
        if (i < nt) continue;
        h = hm(hm(50 + (uint32_t)gi, (uint32_t)ct[k]), (uint32_t)nt);
        cx[0] = h; cx[1] = hm(h, z->ah[gi] & 0xf); cx[2] = hm(h, z->ah[gi] & 0xfff); cx[3] = hm(h, ctx + 0x100);
        cx[4] = hm(hm(h, ctx), z->ah[gi] & 0xff);
        if (bit_(z, want == cd[k], 5, 3300 + gi * 64 + ct[k] * 8 + nt)) { z->ah[gi] = z->ah[gi] << 3 | (uint32_t)ct[k]; return cd[k]; }
        tried[nt++] = cd[k];
    }
    z->ah[gi] = z->ah[gi] << 3 | 7;
    d = from + num(z, (int64_t)want - from, 5 + (uint32_t)gi, (uint32_t)z->lastnb, (uint32_t)ct[0], 0);
    if (z->bad || d < 0 || d >= (int64_t)lim) { z->bad = 1; d = 0; }
    return (uint32_t)d;
}

static void face(Z *z, const Tpl *T, uint32_t *f)
{
    uint32_t id[MAXC], r[MAXC], tw[MAXC], at[2][MAXC], *cx = z->cx, e, h, uvold = z->maxr[1];
    uint8_t fresh[MAXC];
    int n = T->nc, k = T->k, i, j, m, q;
    for (j = 0; j < n; j++) {
        Cand c;
        uint32_t raw = z->enc ? f[j * k] : 0, want = NONE, got = NONE, from, cd[3];
        int jj = j > 3 ? 3 : j, j2 = j > 2 ? 2 : j, isnew, ct[3];
        c.n = 0;
        if (z->enc) want = z->seenc[z->canon[raw]];
        if (j >= 2) for (e = z->eo[id[0]], i = 0; e != NONE && i < 4; i++, e = z->e[e].onext) cand(z, &c, z->e[e].to, j == n - 1 ? i : i + 4);
        if (j) for (e = z->ei[id[j - 1]], i = 0; e != NONE && i < 4; i++, e = z->e[e].inext) cand(z, &c, z->e[e].from, j >= 2 ? 4 + i : i);
        if (z->np) {
            for (i = 0; i < 3; i++) cand(z, &c, z->p1[i], 8 + i);
            if (j) cand(z, &c, id[j - 1] + 1, 11);
            cand(z, &c, z->p1[j2] + 1, 12);
            if (z->np > 1) for (i = 0; i < 3; i++) cand(z, &c, z->p2[i], 13 + i);
        }
        for (i = m = 0; i < c.n; i++) {
            for (q = 0; q < j && q < 4 && c.id[i] != id[q]; q++) { }
            if (q == j || q == 4) { c.id[m] = c.id[i]; c.typ[m++] = c.typ[i]; }
        }
        c.n = m;
        h = hm((uint32_t)(jj + (n > 4 ? 4 : n - 3) * 8), 1);
        cx[0] = h; cx[1] = hm(h, z->hist & 0xfff); cx[2] = hm(h, z->hist & 0xffffff);
        cx[3] = hm(h, c.n ? (uint32_t)c.typ[0] : 99); cx[4] = hm(cx[3], z->pat & 0xffff); cx[3] = hm(cx[3], z->hist & 63);
        cx[5] = hm(hm(h, (uint32_t)c.n), z->pat);
        fresh[j] = (uint8_t)(isnew = bit_(z, want == NONE, 6, 3500 + jj));
        z->hist = z->hist << 1 | (uint32_t)isnew;
        from = j ? r[j - 1] : z->np ? z->c2r[z->p1[0]] : 0;
        cd[1] = z->maxr[0]; cd[2] = from + 1; ct[0] = 2; ct[1] = isnew ? 0 : 3; ct[2] = isnew ? 1 : 4;
        if (isnew) {
            uint32_t A = j ? r[j - 1] : z->np ? z->c2r[z->p1[2]] : NONE, B = j >= 2 ? r[0] : z->np ? z->c2r[z->p1[1]] : NONE, C = NONE;
            int kind = j == 2 ? 0 : 2;
            z->pat = z->pat << 4 | 14;
            raw = rowno(z, 0, raw, cd + 1, ct + 1, 2, from, z->g[0].n, 20 + (uint32_t)jj);
            if (z->bad || z->r2c[raw] != NONE) { z->bad = 1; return; }
            if (j == 2 && (e = efind(z, id[1], id[0])) != NONE) { C = z->c2r[z->e[e].third]; kind = 1; }
            if (j == 3 && n == 4) { C = r[1]; kind = 3; }
            if (j > 3) { B = r[j - 2]; C = r[j - 3]; }
            if (C == NONE && z->np) C = z->c2r[z->nv - 1];
            row(z, 0, raw, A, B, C, kind);
            if (z->bad) return;
            got = z->nv++;
            z->c2r[got] = raw; z->r2c[raw] = got; z->eo[got] = z->ei[got] = NONE;
            if (z->enc) z->seenc[z->canon[raw]] = got;
        } else {
            for (i = 0; i < c.n && got == NONE; i++) {
                h = hm(hm((uint32_t)jj, 2), (uint32_t)c.typ[i]);
                cx[0] = h; cx[1] = hm(h, (uint32_t)i); cx[2] = hm(h, z->pat & 0xff); cx[3] = hm(cx[1], z->pat & 0xfff);
                cx[4] = hm(cx[1], z->pat); cx[5] = hm(cx[1], z->hist & 0x1ff);
                if (bit_(z, c.id[i] == want, 6, 3510 + j2 * 16 + c.typ[i])) { got = c.id[i]; z->pat = z->pat << 4 | (uint32_t)c.typ[i]; }
            }
            if (got == NONE) {
                int64_t o = j ? id[j - 1] : z->np ? z->p1[0] : 0;
                z->pat = z->pat << 4 | 15;
                o += num(z, (int64_t)want - o, 1 + (uint32_t)jj, (uint32_t)z->lastnb, z->pat & 0xff, 0);
                if (z->bad || o < 0 || o >= (int64_t)z->nv) { z->bad = 1; return; }
                got = (uint32_t)o;
            }
            if (z->welded) raw = z->c2r[got];
            else {                                          /* which of the equal vertices? */
                cd[0] = z->c2r[got];
                raw = rowno(z, 0, raw, cd, ct, 3, from, z->g[0].n, 24 + (uint32_t)jj);
                if (z->bad) return;
                if (z->r2c[raw] == NONE) {
                    z->r2c[raw] = got;
                    if (!z->enc) {
                        memcpy(z->g[0].s + (size_t)raw * 3, z->g[0].s + (size_t)cd[0] * 3, 3 * sizeof(int64_t));
                        memcpy(z->g[0].fl + (size_t)raw * 3, z->g[0].fl + (size_t)cd[0] * 3, 3);
                    }
                    z->g[0].done[raw] = 1;
                } else if (z->r2c[raw] != got) { z->bad = 1; return; }
                z->c2r[got] = raw;
            }
        }
        if (raw >= z->maxr[0]) z->maxr[0] = raw + 1;
        id[j] = got; r[j] = raw; f[j * k] = raw;
    }
    for (j = 0; j < n; j++) tw[j] = efind(z, id[(j + 1) % n], id[j]);       /* the faces across the edges */
    for (m = 0; m < 2; m++) {
        int off = m ? T->nx : T->tx;
        Group *g = &z->g[m + 1];
        if (!off) { for (j = 0; j < n; j++) at[m][j] = NONE; continue; }
        for (j = 0; j < n; j++) {
            uint32_t p = tw[(j + n - 1) % n], cd[7], a = NONE, b = NONE, c = z->at[m][r[j]], l = j ? at[m][j - 1] : z->lastat[m], ctx, got;
            int ct[7], nc = 0;
            if (tw[j] != NONE) a = z->e[tw[j]].at[m][0];
            if (p != NONE) b = z->e[p].at[m][1];
            ctx = (uint32_t)((a != NONE) | (b != NONE) << 1 | (a == b) << 2 | (c != NONE) << 3 | (c == a) << 4 | fresh[j] << 5 | (l == a || l == b) << 6);
            if (m && T->tx) ctx |= (uint32_t)(at[0][j] >= uvold) << 7;
            if (l == NONE) l = 0;
            if (a != NONE) { cd[nc] = a; ct[nc++] = 0; }
            if (b != NONE) { cd[nc] = b; ct[nc++] = 1; }
            if (c != NONE) { cd[nc] = c; ct[nc++] = 2; }
            cd[nc] = z->maxr[m + 1]; ct[nc++] = 3; cd[nc] = l; ct[nc++] = 4; cd[nc] = r[j]; ct[nc++] = 5; cd[nc] = l + 1; ct[nc++] = 6;
            got = rowno(z, m + 1, z->enc ? f[j * k + off] : 0, cd, ct, nc, l, g->n, ctx);
            if (z->bad) return;
            f[j * k + off] = at[m][j] = z->at[m][r[j]] = z->lastat[m] = got;
            if (got >= z->maxr[m + 1]) z->maxr[m + 1] = got + 1;
        }
        if (m) continue;
        for (j = 0; j < n; j++) if (!g->done[at[0][j]]) {   /* new texture coordinates, from those of the other corners */
            uint32_t A = NONE, B = NONE, C = NONE, pv = at[0][(j + n - 1) % n], nx = at[0][(j + 1) % n], pp = at[0][(j + n - 2) % n];
            int kind = 2;
            if (g->done[pv] && g->done[nx]) {
                A = pv; B = nx; kind = 0;
                if (n == 4 && g->done[pp]) { C = pp; kind = 3; }
                e = tw[(j + 1) % n];
                if (n == 3 && e != NONE && z->e[e].at[0][0] == nx && z->e[e].at[0][1] == pv && z->e[e].at[0][2] != NONE) {
                    C = z->e[e].at[0][2]; kind = 1;
                }
            } else if (g->done[pv]) { A = pv; if (n > 3 && g->done[pp]) B = pp; }
            else A = g->done[nx] ? nx : z->lastuv;
            row(z, 1, at[0][j], A, B, C, kind);
            z->lastuv = at[0][j];
            if (z->bad) return;
        }
    }
    for (j = 0; j < n; j++) {                               /* close the open edges this face completes, open the others */
        for (i = 0; i < j && tw[j] != NONE; i++) if (tw[i] == tw[j]) tw[j] = NONE;
        if (tw[j] != NONE) eclose(z, tw[j]);
    }
    for (j = 0; j < n; j++) if (tw[j] == NONE) {
        int a = (j + 1) % n, b = (j + 2) % n;
        Edge *d = eopen(z, id[j], id[a], id[b]);
        if (z->bad) return;
        if (d) for (m = 0; m < 2; m++) { d->at[m][0] = at[m][a]; d->at[m][1] = at[m][j]; d->at[m][2] = at[m][b]; }
    }
    memcpy(z->p2, z->p1, sizeof z->p1);
    for (i = 0; i < 3; i++) z->p1[i] = id[n - 3 + i];
    if (z->np < 2) z->np++;
}

/* The vertices of a line element: mostly the last one again, or the next */
static void poly(Z *z, const Tpl *T, uint32_t *f)
{
    static const int ct[2] = {6, 5};
    uint32_t cd[2];
    int j;
    for (j = 0; j < T->nn && !z->bad; j++) {
        cd[0] = z->lastl + 1; cd[1] = z->lastl;
        if (!j) { cd[0] = z->lastl; cd[1] = z->lastl + 1; }
        z->lastl = f[j] = rowno(z, 0, f[j], cd, ct, 2, z->lastl, z->g[0].n, j ? 29 : 28);
    }
}

/* ---- normals. Directions are in units of 2^-30 */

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

static uint32_t to_f32(int64_t v)                           /* the f32 nearest to v / 2^30; |v| < 2^40 */
{
    uint32_t s = v < 0 ? 0x80000000u : 0;
    uint64_t a = (uint64_t)abs64(v);
    int sh = bitlen(a) - 24;
    if (!a) return 0;
    if (sh > 0) { a = (a + ((uint64_t)1 << (sh - 1))) >> sh; if (a >> 24) { a >>= 1; sh++; } }
    else a <<= -sh;
    return s | (uint32_t)(sh + 23 - 30 + 127) << 23 | ((uint32_t)a & 0x7fffff);
}

static int64_t f32_fix(int64_t o, int k)                    /* the f32 with ord() o, times 2^k, limited to about 2^61 */
{
    uint32_t b = (uint32_t)abs64(o);
    int e = (int)(b >> 23) - 150 + k;
    int64_t m = (b & 0x7fffff) | 0x800000;
    if (!(b >> 23)) return 0;
    if (e >= 0) m = e > 36 ? (int64_t)1 << 61 : m << e;
    else m = e < -40 ? 0 : m >> -e;
    return o < 0 ? -m : m;
}

static int64_t to_s(const Fmt *f, int64_t v)                /* v / 2^30 as a number of format f; |v| <= 2^34 */
{
    int d = f->dec - f->pad, e = d > 8 ? 8 : d;
    if (f->kind == F32) return ord(to_f32(v));
    v = asr64(v * P10[e] + (1 << 29), 30);
    if (d > e) v = abs64(v) > LIM / P10[d - e] ? (v < 0 ? -LIM : LIM) : v * P10[d - e];
    return v;
}

static int64_t from_s(const Fmt *f, int64_t s)              /* and back, limited to +-2^34 */
{
    int d = f->dec - f->pad, e = d > 8 ? 8 : d;
    int64_t lim = (int64_t)1 << 34;
    if (f->kind == F32) s = f32_fix(s, 30);
    else {
        s /= P10[d - e];
        if (abs64(s) >= (int64_t)1 << 33) s = s < 0 ? -lim : lim;
        else s = s * ONE30 / P10[e];
    }
    return s > lim ? lim : s < -lim ? -lim : s;
}

static uint32_t howfar(int64_t d) { int b = bitlen((uint64_t)d); return b < 4 ? 0 : b < 15 ? 1 : b < 21 ? 2 : b < 24 ? 3 : b < 28 ? 4 : 5; }

/* Sums for the predictions: per normal row, the unit normals of the faces that use it, weighted by the angle at the
 * corner (sum[0..2]) and equally (sum[3..5]); per canonical vertex, all its faces, weighted by the angle. */
static void sums(Z *z, const int64_t *pos, int64_t *sum, int64_t *vsum, uint32_t *owner)
{
    uint32_t l;
    size_t fp = 0;
    int64_t u[MAXC][3], N[3], c[3], nn[3], a[3], b[3];
    for (l = 0; l < z->nrec; l++) {
        const Tpl *T = tplat(z, z->rec[l]);
        const uint32_t *f = z->f + fp;
        int n = T->nc, k = T->k, i, j, t = 0;
        if (T->type == ROWL) fp += (size_t)T->nn;
        if (T->type != ROWF) continue;
        fp += (size_t)T->nn;
        for (j = 0; j < n; j++) {
            for (i = 0; i < 3; i++) u[j][i] = pos[(size_t)f[j * k] * 3 + (size_t)i] - pos[(size_t)f[0] * 3 + (size_t)i];
            i = top(u[j]);
            if (i > t) t = i;
        }
        if (!t) continue;
        t -= n > 4 ? 25 : 29;
        for (j = 0; j < n; j++) for (i = 0; i < 3; i++) u[j][i] = scale(u[j][i], t);
        N[0] = N[1] = N[2] = 0;
        for (j = 1; j + 1 < n; j++) { cross(u[j], u[j + 1], c); for (i = 0; i < 3; i++) N[i] += c[i]; }
        unit(N, nn);
        for (j = 0; j < n; j++) {
            int64_t w, *v = vsum + (size_t)z->r2c[f[j * k]] * 3;
            for (i = 0; i < 3; i++) { a[i] = u[(j + 1) % n][i] - u[j][i]; b[i] = u[(j + n - 1) % n][i] - u[j][i]; }
            w = angle(a, b);
            for (i = 0; i < 3; i++) c[i] = asr64(nn[i] * w, 30);
            for (i = 0; i < 3; i++) v[i] += c[i];
            if (T->nx) {
                uint32_t r = f[j * k + T->nx];
                owner[r] = z->r2c[f[j * k]];
                for (i = 0; i < 3; i++) { sum[(size_t)r * 6 + (size_t)i] += c[i]; sum[(size_t)r * 6 + 3 + (size_t)i] += nn[i]; }
            }
        }
    }
}

static int same(const Z *z, const Group *g, size_t a, size_t b)      /* three numbers, equal as text */
{
    size_t i;
    for (i = 0; i < 3; i++) {
        int64_t s = g->s[a + i], t = g->s[b + i];
        if (g->fl[a + i] != g->fl[b + i]) return 0;
        if (s != t && (!(g->fl[a + i] & EXC) || (s & 255) != (t & 255) || memcmp(z->src + (s >> 8), z->src + (t >> 8), (size_t)(s & 255)))) return 0;
    }
    return 1;
}

static void normals(Z *z)
{
    Group *g = &z->g[2], *p = &z->g[0];
    size_t np = (size_t)p->n * 3, i;
    int64_t *pos = (int64_t *)malloc((np + 1) * 8), *sum = (int64_t *)calloc((size_t)g->n * 6, 8), *vsum = (int64_t *)calloc((size_t)z->nv * 3 + 1, 8);
    uint32_t *owner = (uint32_t *)malloc((size_t)g->n * 4), *fol = (uint32_t *)malloc((size_t)8 << 16), *cx = z->cx, r, hh = 0;
    int64_t score[3] = {0, 0, 0};
    int nb[3] = {0, 0, 0}, w, k;
    if (!pos || !sum || !vsum || !owner || !fol) { z->bad = z->nomem = 1; goto done; }
    memset(owner, 255, (size_t)g->n * 4); memset(fol, 255, (size_t)8 << 16);
    if (p->f.kind == F32) {                                 /* the largest position gets 40 bits */
        int64_t m = 0;
        for (i = 0; i < np; i++) if (abs64(val(p, i)) > m) m = abs64(val(p, i));
        for (i = 0; i < np; i++) pos[i] = f32_fix(val(p, i), 166 - (int)(m >> 23));
    } else for (i = 0; i < np; i++) pos[i] = val(p, i);
    sums(z, pos, sum, vsum, owner);
    for (r = 0; r < g->n && !z->bad; r++) {
        int64_t pr[3][3], *P, df = 0, e;
        size_t at = (size_t)r * 3;
        uint32_t c[3] = {NONE, NONE, NONE}, k1 = 0, k2 = 0, dq;
        int best = 0, hit = 0, big = 0, o[3];
        for (w = 0; w < 3; w++) {
            const int64_t *s = w < 2 ? sum + (size_t)r * 6 + w * 3 : owner[r] != NONE ? vsum + (size_t)owner[r] * 3 : sum + (size_t)r * 6;
            if (!z->rawn) unit(s, pr[w]);
            else for (k = 0; k < 3; k++) pr[w][k] = s[k] > 16 * ONE30 ? 16 * ONE30 : s[k] < -16 * ONE30 ? -16 * ONE30 : s[k];
            if (score[w] < score[best]) best = w;
        }
        P = pr[best];
        for (w = 0; w < 3; w++) for (k = 0; k < 3; k++) if (abs64(pr[w][k] - P[k]) > df) df = abs64(pr[w][k] - P[k]);
        dq = howfar(df);
        for (k = 0; k < 3; k++) k2 = hm(k2, h64(asr64(P[k] + (1 << 13), 14)));
        k2 = (k2 >> 16) + 65536; c[1] = fol[k2];            /* what a shape like this had, what followed the last normal */
        if (r) { for (k = 0; k < 3; k++) k1 = hm(k1, h64(val(g, at - 3 + (size_t)k))); k1 >>= 16; c[0] = r - 1; c[2] = fol[k1]; }
        for (w = 0; w < 3 && !hit; w++) {
            size_t q = (size_t)c[w] * 3;
            uint32_t far, h = hm(80, (uint32_t)w);
            if (c[w] == NONE || (w && c[w] == c[0]) || (w > 1 && c[w] == c[1])) continue;
            for (k = 0, e = 0; k < 3; k++) { int64_t d = abs64(from_s(&g->f, val(g, q + (size_t)k)) - P[k]); if (d > e) e = d; }
            far = howfar(e);
            cx[0] = h; cx[1] = hm(h, hh & 255); cx[2] = hm(h, far + 100); cx[3] = hm(hm(h, far), hh & 15);
            hit = bit_(z, z->enc && same(z, g, at, q), 4, 3570 + w);
            if (hit) for (k = 0; k < 3; k++) { g->s[at + (size_t)k] = g->s[q + (size_t)k]; g->fl[at + (size_t)k] = g->fl[q + (size_t)k]; }
        }
        hh = hh * 2 + (uint32_t)hit;
        for (k = 1; k < 3; k++) if (abs64(P[k]) > abs64(P[big])) big = k;
        o[0] = (big + 1) % 3; o[1] = (big + 2) % 3; o[2] = big;     /* the largest component last: the others fix it */
        for (k = 0; k < 3 && !hit && !z->bad; k++) {
            size_t a = at + (size_t)o[k];
            int64_t v = P[o[k]], u = 1, q, x, want = z->enc ? val(g, a) : 0, limit = g->f.kind == F32 ? F32_LIM : LIM;
            int fl = z->enc ? g->fl[a] : 0, dd = 0, ex = 0;
            if (k == 2 && !z->rawn) {
                int64_t s = from_s(&g->f, val(g, at + (size_t)o[0])), t = from_s(&g->f, val(g, at + (size_t)o[1]));
                if (abs64(s) <= ONE30 && abs64(t) <= ONE30 && s * s + t * t < ONE30 * ONE30) {
                    s = (int64_t)isqrt64((uint64_t)(ONE30 * ONE30 - s * s - t * t));
                    v = v < 0 ? -s : s;
                }
            }
            cx[0] = hm(81, (uint32_t)k); cx[1] = hm(cx[0], (uint32_t)g->eh[o[k]]);
            w = bit_(z, fl & EXC, 2, 3575);
            g->eh[o[k]] = (g->eh[o[k]] * 2 + w) & 15;
            if (w) {
                uint32_t len = z->enc ? (uint32_t)(g->s[a] & 255) : 0;
                size_t off = text(z, z->enc ? (size_t)(g->s[a] >> 8) : 0, &len, 1);
                g->s[a] = (int64_t)off << 8 | len; g->fl[a] = EXC;
                continue;
            }
            q = to_s(&g->f, v);
            if (g->f.kind == FREE) { dd = spare(z, g, want, 82, q, dq, 0, 3580); u = P10[dd]; q = div_round(q, u); }
            if (g->f.kind == F32) { ex = 30 - bitlen((uint64_t)abs64(v)); ex = ex < 0 ? 0 : ex > 20 ? 20 : ex; }
            x = q + num(z, want / u - q, 36 + (uint32_t)k, (uint32_t)nb[k], k ? (uint32_t)nb[k - 1] : (uint32_t)nb[2] + 64, dq * 32 + (uint32_t)ex);
            nb[k] = z->lastnb;
            if (abs64(x) > limit / u) { z->bad = 1; x = 0; }
            x *= u; fl = 0;
            if (!x) { cx[0] = hm(83, (uint32_t)k); cx[1] = hm(cx[0], P[o[k]] < 0); fl = bit_(z, z->enc && g->fl[a] == NEG0, 2, 3612) ? NEG0 : 0; }
            if (!z->enc) { g->s[a] = x; g->fl[a] = (uint8_t)fl; }
        }
        if (r) fol[k1] = r;
        fol[k2] = r;
        for (w = 0; w < 3; w++) {                           /* which weights have been the best lately */
            for (k = 0, e = 0; k < 3; k++) e += abs64(from_s(&g->f, val(g, at + (size_t)k)) - pr[w][k]);
            score[w] += asr64((e > 2 * ONE30 ? 2 * ONE30 : e) - score[w], 3);
        }
    }
done:
    free(pos); free(sum); free(vsum); free(owner); free(fol);
}

/* ---- lines */

/* What the template s is, from its text. \1 stands for a number; \2 for a minus sign and a number that counts back from
 * the last row, in faces and lines. Returns 0 if it is not a valid one. */
static int blank(uint8_t c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

static int tag(const uint8_t *s, uint32_t len)              /* the row an XML line holds: ROWV, ROWF or LIT */
{
    uint32_t i = 0;
    while (i < len && blank(s[i])) i++;
    return len - i > 8 && !memcmp(s + i, "<vertex ", 8) ? ROWV : len - i > 10 && !memcmp(s + i, "<triangle ", 10) ? ROWF : LIT;
}

static int tpl_parse(Tpl *T, const uint8_t *s, uint32_t len, int syntax)
{
    uint32_t i, c = 0;
    uint8_t N = 1;                                          /* what marks a number here */
    int shape = 0;
    T->type = LIT; T->nn = T->nc = T->k = T->tx = T->nx = T->rel = 0;
    for (i = 0; i < len; i++) if (s[i] == 1 || s[i] == 2) { if (!c) N = s[i]; else if (s[i] != N) return 0; c++; }
    if (!c) return 1;
    if (len < 4 || c > MAXC * 3) return 0;
    if (syntax) {
        for (i = 0; i < len; i++) if (s[i] == N && (!i || i + 1 == len || s[i - 1] != '"' || s[i + 1] != '"')) return 0;
        T->type = tag(s, len); T->nn = T->nc = 3; T->k = 1;
        return T->type != LIT && c == 3 && N == 1;
    }
    T->nn = c; T->rel = N == 2;
    if (T->rel && s[0] != 'f' && s[0] != 'l') return 0;
    if (s[0] == 'l' && s[1] == ' ') {
        T->type = ROWL; T->k = 1; T->nc = T->nn;
        for (i = 2; i + 1 < len; i++) if (s[i] == N && s[i + 1] == N) return 0;
        return c <= MAXC;
    }
    if (s[0] == 'v') for (i = 2; i + 1 < len; i++) if (s[i] == N && s[i + 1] == N) return 0;
    if (s[0] == 'v' && (s[1] == ' ' || s[1] == '\t')) { T->type = ROWV; return c >= 3 && c <= 3 + MAXNC; }
    if (s[0] == 'v' && s[1] == 't' && s[2] == ' ') { T->type = ROWT; return c <= MAXNC; }
    if (s[0] == 'v' && s[1] == 'n' && s[2] == ' ') { T->type = ROWN; return c == 3; }
    if (s[0] != 'f' || s[1] != ' ') return 0;
    T->type = ROWF;
    for (i = 2; i < len; i++) {                             /* corners: 1 v, 2 v/vt, 3 v//vn, 4 v/vt/vn, 5 v/, all alike */
        int q = 1;
        if (s[i] == '/') return 0;
        if (s[i] != N) continue;
        if (i + 2 < len && s[i + 1] == '/' && s[i + 2] == N) { q = 2; i += 2; if (i + 2 < len && s[i + 1] == '/' && s[i + 2] == N) { q = 4; i += 2; } }
        else if (i + 3 < len && s[i + 1] == '/' && s[i + 2] == '/' && s[i + 3] == N) { q = 3; i += 3; }
        else if (i + 1 < len && s[i + 1] == '/') { q = 5; i++; }
        if (i + 1 < len && s[i + 1] == N) return 0;         /* numbers need something between them */
        if (shape && q != shape) return 0;
        shape = q; T->nc++;
    }
    T->k = shape == 1 || shape == 5 ? 1u : shape == 4 ? 3u : 2u; T->tx = shape == 2 || shape == 4; T->nx = shape == 3 ? 1u : shape == 4 ? 2u : 0u;
    return T->nc >= 3 && T->nc <= MAXC;
}

static int tpl_fits(const Z *z, const Tpl *T)               /* the numbers per row are the same in the whole file */
{
    return T->type == ROWV ? T->nn == 3 + z->g[3].nc : T->type == ROWT ? T->nn == z->g[1].nc : 1;
}

static int tpl_add(Z *z, const Tpl *T)
{
    if (z->ntpl == z->ctpl * TBLK) {                        /* in blocks, so that no copy is made to grow */
        Tpl **q = z->tpl;
        if (!(z->ctpl & (z->ctpl - 1))) q = (Tpl **)realloc(z->tpl, (size_t)(z->ctpl ? z->ctpl * 2 : 1) * sizeof(Tpl *));
        if (q) { z->tpl = q; q[z->ctpl] = (Tpl *)malloc(TBLK * sizeof(Tpl)); }
        if (!q || !q[z->ctpl]) { z->bad = z->nomem = 1; return 0; }
        z->ctpl++;
    }
    *tplat(z, z->ntpl++) = *T;
    return 1;
}

/* The template of every line: what followed the last three or two lines before, else its number; the number after the
 * last one means a new template, whose text follows. z->room: what is left of the output size. */
static void lines(Z *z)
{
    uint32_t *s1 = (uint32_t *)calloc((size_t)2 << 16, 4), *s2 = s1 + 65536, *cx = z->cx, a = 0, b = 0, c = 0, h = 0, l, known = 0;
    if (!s1) { z->bad = z->nomem = 1; return; }
    z->room = z->n;
    for (l = 0; l < z->nrec && !z->bad; l++) {
        uint32_t k1 = hm(a, b) >> 16, k2 = hm(hm(a, b), c) >> 16, g2 = s2[k2], g1 = s1[k1], t = z->enc ? z->rec[l] : 0;
        const Tpl *T;
        int hit;
        cx[0] = hm(60, h & 255); cx[1] = hm(61, hm(a, g2)); cx[2] = hm(62, k2); cx[3] = hm(63, hm(k2, h & 15));
        hit = bit_(z, t == g2 && t < known, 4, 3560); h = h * 2 + (uint32_t)hit;
        if (hit) t = g2;
        else if (g1 != g2) {
            cx[0] = hm(64, g1); cx[1] = hm(65, hm(a, g1)); cx[2] = hm(66, k1);
            hit = bit_(z, t == g1 && t < known, 3, 3561);
            if (hit) t = g1;
        }
        if (!hit) {
            int64_t v = num(z, t, 40, a < 63 ? a : 63, 0, 0);
            if (z->bad || v < 0 || v > (int64_t)known) { z->bad = 1; break; }
            t = (uint32_t)v;
            if (t == known) {
                Tpl N;
                if (z->enc) { uint32_t len; N = *tplat(z, t); len = N.len; text(z, N.off, &len, 0); }
                else {
                    uint32_t len = 0;
                    N.off = (uint32_t)text(z, 0, &len, 0); N.len = len;
                    if (z->bad || z->ntpl >= MAXTPL(z->n) || !tpl_parse(&N, z->src + N.off, N.len, z->syntax) || !tpl_fits(z, &N) || !tpl_add(z, &N)) { z->bad = 1; break; }
                }
                known++;
            }
        }
        if (t >= known) { z->bad = 1; break; }
        T = tplat(z, t);
        if (T->len > z->room) { z->bad = 1; break; }           /* every number is at least one character long */
        z->room -= T->len;
        if (!z->enc) {
            z->rec[l] = t;
            if (T->type >= ROWF) z->nf += (size_t)T->nn;
            else if (T->type != LIT) z->g[T->type - ROWV].n++;
        }
        s1[k1] = s2[k2] = t; c = b; b = a; a = t;
    }
    if (z->g[3].nc) z->g[3].n = z->g[0].n;
    free(s1);
}

/* ---- both directions */

static void z_free(Z *z)
{
    int i;
    if (!z) return;
    for (i = 0; i < 4; i++) { free(z->g[i].s); free(z->g[i].fl); free(z->g[i].done); }
    for (i = 0; (uint32_t)i < z->ctpl; i++) free(z->tpl[i]);
    free(z->t); free(z->txt); free(z->tpl); free(z->rec); free(z->f); free(z->c2r); free(z->r2c); free(z->eo); free(z->ei);
    free(z->at[0]); free(z->at[1]); free(z->canon); free(z->seenc); free(z->e); free(z->seen); free(z);
}

static Z *z_new(int enc, size_t n)
{
    Z *z = (Z *)calloc(1, sizeof(Z));
    int i, j, pi = 0, b = bitlen(n / 60) + 3;
    if (!z) return NULL;
    z->enc = enc; z->n = n;
    for (i = -2047; i <= 2047; i++) {                       /* stretch = inverse of squash */
        int v = squash(i);
        for (j = pi; j <= v; j++) z->stretch[j] = (int16_t)i;
        pi = v + 1;
    }
    for (j = pi; j < 4096; j++) z->stretch[j] = 2047;
    for (i = 0; i < 1024; i++) z->dt[i] = 131072u / (2u * (uint32_t)i + 3u);
    for (i = 0; i < NSETS; i++) for (j = 0; j < NIN - 1; j++) z->w[i][j] = 20000;
    z->tbits = b < 14 ? 14 : b > 22 ? 22 : b; z->pbits = z->tbits - 2;
    z->x2 = 0xffffffffu; z->efree = NONE; z->lastat[0] = z->lastat[1] = z->lastuv = NONE;
    z->t = (uint32_t *)malloc((size_t)4 << z->tbits); z->seen = (int64_t *)calloc((size_t)3 << z->pbits, sizeof(int64_t));
    if (!z->t || !z->seen) { z_free(z); return NULL; }
    for (i = 0; i < 1 << z->tbits; i++) z->t[i] = P_INIT;
    return z;
}

static void *words(Z *z, size_t n, int fill)                /* n + 1 u32 */
{
    void *p = malloc((n + 1) * 4);
    if (!p) z->bad = z->nomem = 1; else memset(p, fill, (n + 1) * 4);
    return p;
}

static void body(Z *z)
{
    size_t fp = 0, i;
    uint32_t l;
    int k;
    lines(z);
    if (z->bad) return;
    for (k = 0; k < 4; k++) {
        Group *g = &z->g[k];
        size_t m = (size_t)g->n * (size_t)g->nc;
        g->done = (uint8_t *)calloc((size_t)g->n + 1, 1);
        if (!z->enc) { g->s = (int64_t *)calloc(m + 1, 8); g->fl = (uint8_t *)calloc(m + 1, 1); }
        if (!g->s || !g->fl || !g->done) { z->bad = z->nomem = 1; return; }
    }
    if (!z->enc) z->f = (uint32_t *)words(z, z->nf, 0);
    i = z->g[0].n;
    z->c2r = (uint32_t *)words(z, i, 0); z->r2c = (uint32_t *)words(z, i, 255); z->eo = (uint32_t *)words(z, i, 255); z->ei = (uint32_t *)words(z, i, 255);
    z->at[0] = (uint32_t *)words(z, i, 255); z->at[1] = (uint32_t *)words(z, i, 255);
    if (z->enc) z->seenc = (uint32_t *)words(z, i, 255);
    z->emax = (uint32_t)(z->n / 16 + 1024); z->ecap = 1024;
    z->e = (Edge *)malloc(z->ecap * sizeof(Edge));
    if (!z->e) z->bad = z->nomem = 1;
    for (l = 0; l < z->nrec && !z->bad; l++) {
        const Tpl *T = tplat(z, z->rec[l]);
        if (T->type < ROWF) continue;
        if (!z->g[0].n) { z->bad = 1; return; }
        if (T->type == ROWF) face(z, T, z->f + fp); else poly(z, T, z->f + fp);
        fp += (size_t)T->nn;
    }
    for (k = 0; k < 4; k++) {
        Group *g = &z->g[k];
        if (k == 2) continue;
        for (l = 0; l < g->n && !z->bad; l++) if (!g->done[l]) row(z, k, l, l ? l - 1 : NONE, l > 1 ? l - 2 : NONE, NONE, 2);
    }
    if (z->bad || !z->g[2].n) return;
    free(z->eo); free(z->ei); free(z->at[0]); free(z->at[1]); free(z->c2r); free(z->e);     /* make room for the sums */
    z->eo = z->ei = z->at[0] = z->at[1] = z->c2r = NULL; z->e = NULL;
    normals(z);
}

/* ---- decoder */

static int render(Z *z, uint8_t *out)
{
    size_t o = 0, at[4] = {0, 0, 0, 0}, fp = 0;
    uint32_t l, i, rows[4] = {0, 0, 0, 0}, base = 0;
    int faces = 0;
    char b[MAXTOK + 32];
    for (l = 0; l < z->nrec; l++) {
        const Tpl *T = tplat(z, z->rec[l]);
        const uint8_t *s = z->src + T->off;
        int c = 0, n;
        if (z->syntax && T->type == ROWV && faces) { base = rows[0]; faces = 0; }
        if (T->type == ROWF) faces = 1;
        for (i = 0; i < T->len; i++) {
            if (s[i] != 1 && s[i] != 2) { if (o == z->n) return 0; out[o++] = s[i]; continue; }
            if (T->type >= ROWF) {
                int64_t v = (int64_t)z->f[fp++] + 1;
                if (T->rel) { v -= (int64_t)rows[c % T->k == 0 ? 0 : c % T->k == T->tx ? 1 : 2] + 1; if (v >= 0) return 0; c++; }
                if (z->syntax) { v -= (int64_t)base + 1; if (v < 0) return 0; }
                n = put_dec(b, v, 0, 0, 0, 0);
            }
            else { int k = T->type == ROWV && c >= 3 ? 3 : T->type - ROWV; n = put_num(z, &z->g[k], at[k]++, b); c++; }
            if (!n || (size_t)n > z->n - o) return 0;
            memcpy(out + o, b, (size_t)n); o += (size_t)n;
        }
        if (T->type != LIT && T->type < ROWF) rows[T->type - ROWV]++;
    }
    return o == z->n;
}

static int fmt_ok(const Fmt *f)
{
    return f->kind == F32 ? f->prt <= SHORTEST && !f->dec && !f->pad : f->kind <= FREE && f->dec <= 18 && f->pad <= f->dec && !f->prt && (f->kind == FIXED || !f->pad);
}

int vulp_obj_decode(const uint8_t *in, size_t in_len, uint8_t *out, size_t n)
{
    Z *z;
    int rc, k;
    if (n > VULP_OBJ_MAXRAW) return VULP_E_PARAM;
    if (in_len < HEAD + 4) return VULP_E_CORRUPT;
    z = z_new(0, n);
    if (!z) return VULP_E_NOMEM;
    z->nrec = (uint32_t)in[0] | (uint32_t)in[1] << 8 | (uint32_t)in[2] << 16 | (uint32_t)in[3] << 24;
    z->welded = in[4] & 1; z->rawn = in[4] >> 1;
    z->bad = z->nrec > n || in[4] > 3 || in[5] > 1;
    z->syntax = in[5];
    for (k = 0; k < 4; k++) {
        const uint8_t *q = in + 6 + 5 * k;
        Fmt *f = &z->g[k].f;
        f->kind = q[0]; f->dec = q[1]; f->pad = q[2]; f->prt = q[3] & 127; f->pt0 = q[3] >> 7; z->g[k].nc = q[4];
        if (!fmt_ok(f) || q[4] > MAXNC || (k == 0 && q[4] != 3) || (k == 2 && q[4] != 3)) z->bad = 1;
    }
    if (!z->bad) {
        z->in = in; z->cap = in_len; z->ip = HEAD;
        for (k = 0; k < 4; k++) z->x = (z->x << 8) | in[z->ip++];
        z->rec = (uint32_t *)words(z, z->nrec, 0);
        if (!z->bad) body(z);
    }
    rc = z->nomem ? VULP_E_NOMEM : z->bad || z->ip != in_len || !render(z, out) ? VULP_E_CORRUPT : VULP_OK;
    z_free(z);
    return rc;
}

/* ---- encoder: parsing and the choice of formats */

/* plain decimal -> digits as an integer (up to LIM) and how many are after the point (up to 22) */
static int scan_dec(const uint8_t *p, int n, int64_t *m, int *d, int *neg)
{
    int i = 0, any = 0;
    *neg = 0; *m = 0; *d = -1;
    if (n && p[0] == '-') { *neg = 1; i = 1; }
    for (; i < n; i++) {
        if (p[i] == '.') { if (*d >= 0) return 0; *d = 0; continue; }
        if (p[i] < '0' || p[i] > '9' || *m > LIM / 10 - 1) return 0;
        *m = *m * 10 + (p[i] - '0'); any = 1;
        if (*d >= 0) ++*d;
    }
    if (*d < 0) *d = 0;
    return any && *d <= 22;
}

/* the f32 nearest to m / 10^d; 0 if that is 2^40 or more, or tiny */
static uint32_t dec_f32(int64_t m, int d)
{
    uint64_t q, r, den, low;
    int f = 0, sh, st;
    if (d > 18) { m /= P10[d - 18]; d = 18; }               /* 14 of 17 digits are plenty */
    den = (uint64_t)P10[d]; q = (uint64_t)m / den; r = (uint64_t)m % den;
    if (q >> 40) return 0;
    while (q < 1u << 25 && f < 80) { r *= 2; q *= 2; if (r >= den) { r -= den; q |= 1; } f++; }
    if (q < 1u << 25) return 0;
    sh = bitlen(q) - 24; st = r != 0;
    low = q & (((uint64_t)1 << sh) - 1); q >>= sh;
    if (low > (uint64_t)1 << (sh - 1) || (low == (uint64_t)1 << (sh - 1) && (st || (q & 1)))) { q++; if (q >> 24) { q >>= 1; sh++; } }
    return (uint32_t)(sh - f + 150) << 23 | ((uint32_t)q & 0x7fffff);
}

/* number i of the group, so far a piece of the file, in the group's format; stays that (an exception) if the format cannot write it */
static void convert(const Z *z, Group *g, size_t i)
{
    const Fmt *f = &g->f;
    int64_t tok = g->s[i], m;
    const uint8_t *p = z->src + (tok >> 8);
    int n = (int)(tok & 255), d, neg, ok = 0, dec = f->dec - f->pad;
    char b[MAXTOK + 32];
    g->fl[i] = EXC;
    if (!scan_dec(p, n, &m, &d, &neg)) return;
    if (f->kind == F32) { m = dec_f32(m, d); ok = 1; }
    else if (f->kind == FIXED) { ok = d == f->dec && m % P10[f->pad] == 0; m /= P10[f->pad]; }
    else { while (d > dec && m % 10 == 0) { m /= 10; d--; } ok = d <= dec && m <= LIM / P10[dec - d]; if (ok) m *= P10[dec - d]; }
    if (!ok) return;
    g->s[i] = neg ? -m : m; g->fl[i] = neg && !m ? NEG0 : 0;
    if (put_num(z, g, i, b) != n || memcmp(b, p, (size_t)n)) { g->s[i] = tok; g->fl[i] = EXC; }
}

static void choose(const Z *z, Group *g)
{
    static const int PRT[4] = {PRINT_F, 9, 17, SHORTEST};
    size_t n = (size_t)g->n * (size_t)g->nc, step = 1 + n / 20000, i, all = 0, nz = 0, big = 0, lng = 0, pt0 = 0, hd[19] = {0}, ok[4] = {0}, c;
    int64_t mx[19] = {0}, m;
    int d, neg, k, best = 0;
    Fmt *f = &g->f;
    char b[MAXTOK + 32];
    memset(f, 0, sizeof *f);
    for (i = 0; i < n; i += step) {
        const uint8_t *p = z->src + (g->s[i] >> 8);
        int len = (int)(g->s[i] & 255);
        all++;
        if (!scan_dec(p, len, &m, &d, &neg)) continue;
        if (d <= 18) { hd[d]++; if (m > mx[d]) mx[d] = m; }
        if (len > 2 && p[len - 2] == '.' && p[len - 1] == '0') pt0++;
        big += d <= 15 && m / P10[d] >= 64; lng += m >= 10000000;
        if (m) {
            uint32_t v = dec_f32(m, d) | (neg ? 0x80000000u : 0);
            nz++;
            for (k = 0; k < 4; k++) ok[k] += put_f32(b, v, PRT[k], len > 2 && p[len - 2] == '.' && p[len - 1] == '0') == len && !memcmp(b, p, (size_t)len);
        }
    }
    for (d = 1; d < 19; d++) if (hd[d] > hd[best]) best = d;
    if (hd[best] * 100 >= all * 97) {
        f->dec = best;
        for (f->pad = best; f->pad > 0; f->pad--) {
            size_t good = 0;
            for (i = 0; i < n; i += step) good += scan_dec(z->src + (g->s[i] >> 8), (int)(g->s[i] & 255), &m, &d, &neg) && d == best && m % P10[f->pad] == 0;
            if (good * 1000 >= hd[best] * 998) break;
        }
        if (best == 6 && !f->pad && ok[0] * 1000 >= nz * 995 && big * 2 > all) { f->kind = F32; f->dec = 0; f->prt = PRINT_F; }
        return;
    }
    f->pt0 = pt0 * 50 > all;
    for (k = 1; k < 4; k++) if (ok[k] * 100 >= nz * 95 && lng * 5 > all) { f->kind = F32; f->prt = PRT[k]; return; }
    f->kind = FREE;
    for (d = 18, c = 0; d >= 0; d--) { c += hd[d]; if (c * 500 > all) break; }
    for (f->dec = d < 0 ? 0 : d; f->dec > 0; f->dec--) {    /* the largest numbers must fit */
        for (k = 0; k <= f->dec && mx[k] <= LIM / P10[f->dec - k]; k++) { }
        if (k > f->dec) break;
    }
}

typedef struct { uint32_t *h, mask; } Hash;

static void push(Z *z, int k, size_t off, size_t len)       /* a number of group k: where it is in the file */
{
    z->g[k].s[z->g[k].kh++] = (int64_t)off << 8 | (int64_t)len;       /* kh counts numbers while parsing */
}

static size_t line_end(const uint8_t *in, size_t i, size_t n, int syntax)        /* lines end at \n, in XML also after > */
{
    const uint8_t *t = syntax ? (const uint8_t *)memchr(in + i, '>', n - i) : NULL, *q;
    size_t e = t ? (size_t)(t - in) + 1 : n;
    q = (const uint8_t *)memchr(in + i, '\n', e - i);
    if (q) e = (size_t)(q - in) + 1;
    else if (t) {                                           /* white space that ends the line stays with it */
        if (e < n && in[e] == '\r') e++;
        if (e < n && in[e] == '\n') e++;
    }
    return e;
}

/* split() for XML: the first three quoted values are the numbers */
static int split_xml(const uint8_t *p, size_t len, uint8_t *t, uint32_t *tl, uint32_t *tok, int *nt)
{
    int type = len <= 65535 ? tag(p, (uint32_t)len) : LIT, n = 0;
    size_t i = 0, j;
    if (type == LIT) return LIT;
    *tl = 0;
    while (i < len) {
        t[(*tl)++] = p[i++];
        if (p[i - 1] != '"' || n == 3) continue;
        for (j = i; j < len && p[j] != '"'; j++) if (type == ROWF && (p[j] < '0' || p[j] > '9')) return LIT;
        if (j == len || j == i || j - i > (type == ROWF ? 9 : MAXTOK) || (type == ROWF && p[i] == '0' && j - i > 1)) return LIT;
        tok[n++] = (uint32_t)i << 8 | (uint32_t)(j - i);
        t[(*tl)++] = 1; t[(*tl)++] = '"'; i = j + 1;
    }
    *nt = n;
    return n == 3 ? type : LIT;
}

/* Split one line; its template goes to t (room for the whole line). Returns the type; numbers of faces go to f. */
static int split(const uint8_t *p, size_t len, uint8_t *t, uint32_t *tl, uint32_t *tok, int *nt)
{
    size_t i, j;
    int type = LIT, n = 0;
    uint8_t rel = 1;
    if (len > 3 && p[0] == 'v' && (p[1] == ' ' || p[1] == '\t')) type = ROWV;
    else if (len > 3 && p[0] == 'v' && p[1] == 't' && p[2] == ' ') type = ROWT;
    else if (len > 3 && p[0] == 'v' && p[1] == 'n' && p[2] == ' ') type = ROWN;
    else if (len > 3 && p[0] == 'f' && p[1] == ' ') type = ROWF;
    else if (len > 3 && p[0] == 'l' && p[1] == ' ') type = ROWL;
    if (type == LIT || len > 65535) return LIT;
    i = type == ROWT || type == ROWN ? 2 : 1;
    memcpy(t, p, i); *tl = (uint32_t)i;
    while (i < len) {
        if (p[i] == ' ' || p[i] == '\t' || p[i] == '\r' || p[i] == '\n' || (type == ROWF && p[i] == '/')) { t[(*tl)++] = p[i++]; continue; }
        if (type >= ROWF) {
            int m = p[i] == '-' ? 2 : 1;
            if (n && m != rel) return LIT;                  /* all of a line's numbers are counted the same way */
            rel = (uint8_t)m; i += (size_t)(m == 2);
        }
        for (j = i; j < len && p[j] != ' ' && p[j] != '\t' && p[j] != '\r' && p[j] != '\n' && !(type == ROWF && p[j] == '/'); j++)
            if (type >= ROWF && (p[j] < '0' || p[j] > '9')) return LIT;
        if (n == (type >= ROWF ? MAXC * 3 : 3 + MAXNC) || j - i > MAXTOK || (type >= ROWF && (j == i || p[i] == '0' || j - i > 9))) return LIT;
        tok[n++] = (uint32_t)i << 8 | (uint32_t)(j - i);
        t[(*tl)++] = rel; i = j;
    }
    *nt = n;
    return type;
}

static uint32_t text_hash(const uint8_t *s, uint32_t len)
{
    uint32_t h = 0, i;
    for (i = 0; i < len; i++) h = hm(h, s[i]);
    return h;
}

static int hash_grow(Z *z, Hash *H)                         /* a table for more templates, or the first one */
{
    uint32_t n = H->h ? (H->mask + 1) * 2 : 1024, i, q;
    free(H->h);
    H->h = (uint32_t *)words(z, n, 255); H->mask = n - 1;
    if (!H->h) return 0;
    for (i = 0; i < z->ntpl; i++) {
        for (q = text_hash(z->txt + tplat(z, i)->off, tplat(z, i)->len) & H->mask; H->h[q] != NONE; ) q = (q + 1) & H->mask;
        H->h[q] = i;
    }
    return 1;
}

static int find_tpl(Z *z, Hash *H, const uint8_t *s, uint32_t len, const Tpl *T)     /* its number; new ones are added */
{
    uint32_t h = text_hash(s, len), q, left = PROBES;
    if (z->ntpl * 2 > H->mask && !hash_grow(z, H)) return -1;
    for (q = h & H->mask; H->h[q] != NONE; q = (q + 1) & H->mask) {
        const Tpl *o = tplat(z, H->h[q]);
        if (o->len == len && !memcmp(z->txt + o->off, s, len)) return (int)H->h[q];
        if (!--left) { z->bad = 1; return -1; }
    }
    {
        Tpl N = *T;
        N.off = (uint32_t)z->ntxt; N.len = len;
        memcpy(z->txt + z->ntxt, s, len); z->ntxt += len;
        if (!tpl_add(z, &N)) return -1;
        H->h[q] = z->ntpl - 1;
    }
    return (int)z->ntpl - 1;
}

static void parse(Z *z, const uint8_t *in, size_t n)
{
    size_t i, e, lines = 0, rows[5] = {0}, c;
    uint8_t *t = NULL;
    uint32_t tok[MAXC * 3], tl = 0;
    int nt = 0, k, x, seen = 0, faces = 0;
    uint32_t base = 0;
    Hash H;
    /* first the most rows there can be of each kind and their numbers per row, then the lines */
    for (i = 0; i < n; i = e) {
        e = line_end(in, i, n, z->syntax); lines++;
        if (z->syntax) { k = tag(in + i, (uint32_t)(e - i)); if (k == ROWF) z->cf += 3; else rows[k]++; continue; }
        k = in[i] == 'v' && e - i > 1 ? in[i + 1] == ' ' || in[i + 1] == '\t' ? ROWV : in[i + 1] == 't' ? ROWT : in[i + 1] == 'n' ? ROWN : LIT : LIT;
        rows[k]++;
        if (in[i] == 'f' || in[i] == 'l') for (c = i + 1; c < e; c++) z->cf += in[c] >= '0' && in[c] <= '9' && (in[c - 1] < '0' || in[c - 1] > '9');
    }
    H.h = NULL;
    z->txt = (uint8_t *)malloc(n + 1); t = (uint8_t *)malloc(65536);
    z->rec = (uint32_t *)words(z, lines, 0); z->f = (uint32_t *)words(z, z->cf, 0);
    if (!z->txt || !t || !hash_grow(z, &H) || z->bad) { z->bad = z->nomem = 1; free(H.h); free(t); return; }
    z->g[0].nc = z->g[2].nc = 3;
    for (i = z->syntax ? n : 0; i < n; ) {                  /* the first v and vt rows say how many numbers all have */
        const uint8_t *q = (const uint8_t *)memchr(in + i, '\n', n - i);
        e = q ? (size_t)(q - in) + 1 : n;
        k = split(in + i, e - i, t, &tl, tok, &nt);
        if (k == ROWV && !seen && nt >= 3) { z->g[3].nc = nt - 3; seen = 1; }
        if (k == ROWT && !z->g[1].nc && nt && nt <= MAXNC) z->g[1].nc = nt;
        if (seen && (z->g[1].nc || !rows[ROWT])) break;
        i = e;
    }
    for (k = 0; k < 4; k++) {
        z->g[k].s = (int64_t *)malloc((rows[k == 3 ? ROWV : k + ROWV] * (size_t)z->g[k].nc + 1) * 8);
        z->g[k].fl = (uint8_t *)calloc(rows[k == 3 ? ROWV : k + ROWV] * (size_t)z->g[k].nc + 1, 1);
        if (!z->g[k].s || !z->g[k].fl) z->bad = z->nomem = 1;
    }
    for (i = 0; i < n && !z->bad; i = e) {
        const uint8_t *s = t;
        Tpl T = {0};
        e = line_end(in, i, n, z->syntax);
        k = z->syntax ? split_xml(in + i, e - i, t, &tl, tok, &nt) : split(in + i, e - i, t, &tl, tok, &nt);
        if (k != LIT && (!nt || !tpl_parse(&T, t, tl, z->syntax) || T.type != k || !tpl_fits(z, &T))) k = LIT;
        if (k >= ROWF) {
            for (x = 0; x < nt; x++) {
                uint32_t v = 0, o = tok[x] >> 8, len = tok[x] & 255, u;
                int w = x % T.k;
                Group *g = &z->g[!w ? 0 : w == T.tx ? 1 : 2];
                for (u = 0; u < len; u++) v = v * 10 + (uint32_t)(in[i + o + u] - '0');
                if (z->syntax) v += base + 1;
                if (v > g->n) break;
                if (T.rel) v = g->n + 1 - v;
                z->f[z->nf + (size_t)x] = v - 1;
            }
            if (x < nt) k = LIT; else { z->nf += (size_t)nt; faces = 1; }
        } else if (k != LIT) {
            if (z->syntax && faces) { base = z->g[0].n; faces = 0; }
            for (x = 0; x < nt; x++) push(z, k == ROWV && x >= 3 ? 3 : k - ROWV, i + (tok[x] >> 8), tok[x] & 255);
            z->g[k - ROWV].n++;
        }
        if (k == LIT) { s = in + i; tl = (uint32_t)(e - i); memset(&T, 0, sizeof T); }
        x = find_tpl(z, &H, s, tl, &T);
        if (x >= 0) z->rec[z->nrec++] = (uint32_t)x;
    }
    z->g[3].n = z->g[3].nc ? z->g[0].n : 0;
    for (k = 0; k < 4; k++) z->g[k].kh = 0;
    free(H.h); free(t);
}

/* find equal vertices, and whether the normals are unit vectors */
static void survey(Z *z)
{
    Group *g = &z->g[0];
    uint32_t mask = 1024, *h, i, q, odd = 0, all = 0;
    int k;
    while (mask < g->n * 2) mask *= 2;
    h = (uint32_t *)words(z, mask--, 255); z->canon = (uint32_t *)words(z, g->n, 0); z->welded = 1;
    if (z->bad) { free(h); return; }
    for (i = 0; i < g->n; i++) {
        size_t a = (size_t)i * 3;
        int left = PROBES;
        z->canon[i] = i;
        for (q = 0, k = 0; k < 3; k++) {
            int64_t s = g->s[a + (size_t)k], j;
            if (!(g->fl[a + (size_t)k] & EXC)) q = hm(q, h64(s));
            else for (j = 0; j < (s & 255); j++) q = hm(q, z->src[(s >> 8) + j]);
        }
        for (q &= mask; h[q] != NONE && !same(z, g, (size_t)h[q] * 3, a) && left; left--) q = (q + 1) & mask;
        if (!left) { z->bad = 1; break; }
        if (h[q] == NONE) h[q] = i; else { z->canon[i] = h[q]; z->welded = 0; }
    }
    free(h);
    for (i = 0; i < z->g[2].n; i += 1 + z->g[2].n / 1000) {
        uint64_t s = 0;
        for (k = 0; k < 3; k++) { int64_t v = asr64(from_s(&z->g[2].f, val(&z->g[2], (size_t)i * 3 + (size_t)k)), 10); s += (uint64_t)(v * v); }
        all++; odd += s < ((uint64_t)1 << 40) / 100 * 96 || s > ((uint64_t)1 << 40) / 100 * 104;
    }
    z->rawn = odd * 2 > all;
}

int vulp_obj_encode(const uint8_t *in, size_t n, int syntax, uint8_t *out, size_t cap, size_t *out_len)
{
    Z *z;
    int rc, k;
    if (n > VULP_OBJ_MAXRAW || syntax < 0 || syntax > 1) return VULP_E_PARAM;
    if (memchr(in, 1, n) || memchr(in, 2, n)) return VULP_E_SPACE;      /* they mark numbers in templates */
    if (cap < HEAD + 4) return VULP_E_SPACE;
    z = z_new(1, n);
    if (!z) return VULP_E_NOMEM;
    z->src = in; z->out = out; z->cap = cap; z->ip = HEAD; z->syntax = syntax;
    parse(z, in, n);
    if (!z->bad) {
        for (k = 0; k < 4; k++) {
            Group *g = &z->g[k];
            size_t i;
            choose(z, g);
            for (i = 0; i < (size_t)g->n * (size_t)g->nc; i++) convert(z, g, i);
        }
        survey(z);
    }
    if (!z->bad) {
        for (k = 0; k < 4; k++) out[k] = (uint8_t)(z->nrec >> (8 * k));
        out[4] = (uint8_t)(z->welded | z->rawn << 1); out[5] = (uint8_t)syntax;
        for (k = 0; k < 4; k++) {
            const Fmt *f = &z->g[k].f;
            uint8_t *q = out + 6 + 5 * k;
            q[0] = (uint8_t)f->kind; q[1] = (uint8_t)f->dec; q[2] = (uint8_t)f->pad; q[3] = (uint8_t)(f->prt | f->pt0 << 7); q[4] = (uint8_t)z->g[k].nc;
        }
        body(z);
    }
    for (k = 0; k < 4 && !z->bad; k++) {
        if (z->ip >= cap) { z->bad = 1; break; }
        out[z->ip++] = (uint8_t)(z->x1 >> 24); z->x1 <<= 8;
    }
    rc = z->nomem ? VULP_E_NOMEM : z->bad ? VULP_E_SPACE : VULP_OK;
    *out_len = z->ip;
    z_free(z);
    return rc;
}
