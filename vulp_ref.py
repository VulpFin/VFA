# Copyright (C) 2025 TG11  -  AGPL-3.0-or-later (see LICENSE)
#!/usr/bin/env python3
"""
vulp_ref - pure-Python reference implementation of the VFA2 codecs (vulp/vulp.c), written from VFA2.md.

Two jobs:
  1. An independent check on the C code: Python integers are exact, so the reference cannot have a compiler- or
     CPU-dependent result. test_vfa.py requires the C encoder's output to equal this encoder's output bit for bit,
     and each decoder to accept exactly what the other produced.
  2. A fallback decoder if the _vulp extension is missing (slow: roughly 1 MB/s).

Same API as the _vulp extension (except lz_encode and stl_probe, which only the writer needs). Integer arithmetic only.
"""
import struct

VERSION = 1
BLOCK = 1 << 17
MAXLOG, MINLOG = 12, 5
BLK_RAW, BLK_RLE, BLK_TANS = 0, 1, 2

def _hb(v):                                  # floor(log2(v)), v > 0
    return v.bit_length() - 1

def log2_q16(x):
    if x == 0: return 0
    hb = _hb(x); y = (x << 31) >> hb; r = hb << 16
    for i in range(15, -1, -1):
        y = (y * y) >> 31
        if y >= 2 << 31: y >>= 1; r |= 1 << i
    return r

def cost(data) -> int:
    data = bytes(data); bits = 0
    for done in range(0, len(data), BLOCK):
        blk = data[done:done + BLOCK]; cnt = [0] * 256
        for b in blk: cnt[b] += 1
        lN = log2_q16(len(blk)); nsym = 0
        for c in cnt:
            if c: bits += c * (lN - log2_q16(c)); nsym += 1
        bits += (nsym * 12 + 120) << 16
    return bits

# ---------------------------------------------------------------- tANS

def _spread(freq, log):
    ts = 1 << log; mask = ts - 1; step = (ts >> 1) + (ts >> 3) + 3; pos = 0; sym_at = [0] * ts
    for s, f in enumerate(freq):
        for _ in range(f): sym_at[pos] = s; pos = (pos + step) & mask
    if pos != 0: raise ValueError("corrupt encoded data")
    return sym_at

def _normalise(cnt, nsym, total, log):
    ts = 1 << log; freq = []
    for s in range(nsym):
        f = 0
        if cnt[s]: f = max(1, (cnt[s] * ts + total // 2) // total)
        freq.append(f)
    sm = sum(freq)
    while sm > ts:
        best = None
        for s in range(nsym):
            if freq[s] > 1 and (best is None or freq[s] > freq[best]): best = s
        freq[best] -= 1; sm -= 1
    if sm < ts:
        best = 0
        for s in range(1, nsym):
            if cnt[s] > cnt[best]: best = s
        freq[best] += ts - sm
    return freq

def _enc_block(blk, cnt, log):
    nsym = max(s for s in range(256) if cnt[s]) + 1
    ts = 1 << log
    freq = _normalise(cnt, nsym, len(blk), log)
    sym_at = _spread(freq, log)
    cum = [0]
    for f in freq: cum.append(cum[-1] + f)
    fill = cum[:-1]; stab = [0] * ts
    for u in range(ts):
        s = sym_at[u]; stab[fill[s]] = ts + u; fill[s] += 1
    dnb = [0] * nsym; dfs = [0] * nsym
    for s, f in enumerate(freq):
        if f == 0: continue
        if f == 1: dnb[s] = (log << 16) - ts
        else: mbo = log - _hb(f - 1); dnb[s] = (mbo << 16) - (f << mbo)
        dfs[s] = cum[s] - f
    hdr = bytearray([BLK_TANS]) + struct.pack("<I", len(blk)) + bytes([log, nsym - 1])
    for f in freq: hdr += bytes([0x80 | (f & 0x7F), f >> 7]) if f >= 128 else bytes([f])
    acc = 0; nbits = 0; state = ts
    for i in range(len(blk) - 1, -1, -1):
        sy = blk[i]; nb = (state + dnb[sy]) >> 16
        acc |= (state & ((1 << nb) - 1)) << nbits; nbits += nb
        state = stab[(state >> nb) + dfs[sy]]
    body = acc.to_bytes((nbits + 7) >> 3, "little")
    return bytes(hdr) + struct.pack("<IH", nbits, state - ts) + body

def tans_encode(data) -> bytes:
    data = bytes(data); out = bytearray()
    for done in range(0, len(data), BLOCK):
        blk = data[done:done + BLOCK]; cnt = [0] * 256
        for b in blk: cnt[b] += 1
        present = [s for s in range(256) if cnt[s]]
        best = bytes([BLK_RAW]) + struct.pack("<I", len(blk)) + blk
        if len(present) == 1:
            best = bytes([BLK_RLE]) + struct.pack("<I", len(blk)) + blk[:1]
        else:
            lo = max(MINLOG, _hb(present[-1]) + 2)
            for log in range(lo, MAXLOG + 1):
                if log != lo and log < 9: continue
                e = _enc_block(blk, cnt, log)
                if len(e) < len(best): best = e
        out += best
    return bytes(out)

def tans_decode(payload, n: int) -> bytes:
    p = bytes(payload); ip = 0; out = bytearray()
    def bad(): raise ValueError("corrupt encoded data")
    while len(out) < n:
        if len(p) - ip < 5: bad()
        kind = p[ip]; ln, = struct.unpack_from("<I", p, ip + 1); ip += 5
        if ln == 0 or ln > n - len(out): bad()
        if kind == BLK_RAW:
            if len(p) - ip < ln: bad()
            out += p[ip:ip + ln]; ip += ln
        elif kind == BLK_RLE:
            if len(p) - ip < 1: bad()
            out += p[ip:ip + 1] * ln; ip += 1
        elif kind == BLK_TANS:
            if len(p) - ip < 2: bad()
            log = p[ip]; nsym = p[ip + 1] + 1; ip += 2
            if not MINLOG <= log <= MAXLOG: bad()
            ts = 1 << log; freq = []
            for _ in range(nsym):
                if ip >= len(p): bad()
                f = p[ip]; ip += 1
                if f & 0x80:
                    if ip >= len(p) or p[ip] & 0x80: bad()
                    f = (f & 0x7F) | (p[ip] << 7); ip += 1
                    if f < 128: bad()
                if f > ts: bad()
                freq.append(f)
            if sum(freq) != ts or freq[-1] == 0: bad()
            if len(p) - ip < 6: bad()
            nbits, X = struct.unpack_from("<IH", p, ip); ip += 6
            nbytes = (nbits + 7) >> 3
            if X >= ts or len(p) - ip < nbytes: bad()
            acc = int.from_bytes(p[ip:ip + nbytes], "little")
            if acc >> nbits: bad()                                # padding bits must be zero
            sym_at = _spread(freq, log); nxt = list(freq)
            dsym = [0] * ts; dnb = [0] * ts; dbase = [0] * ts
            for u in range(ts):
                s = sym_at[u]; ns = nxt[s]; nxt[s] += 1; nb = log - _hb(ns)
                dsym[u] = s; dnb[u] = nb; dbase[u] = (ns << nb) - ts
            pos = nbits; blk = bytearray(ln)
            for i in range(ln):
                nb = dnb[X]; blk[i] = dsym[X]
                if nb > pos: bad()
                pos -= nb
                X = dbase[X] + ((acc >> pos) & ((1 << nb) - 1))
            if pos != 0 or X != 0: bad()
            out += blk; ip += nbytes
        else:
            bad()
    if ip != len(p): bad()
    return bytes(out)

# ---------------------------------------------------------------- filters (naive definitions from VFA2.md)

def _check(fid, p):
    p = bytes(p)
    if fid in (0, 3, 4) and p: raise ValueError("bad parameters")
    if fid == 1 and not (len(p) == 1 and 1 <= p[0] <= 32): raise ValueError("bad parameters")
    if fid == 2 and not (len(p) == 2 and p[0] in (2, 4, 8, 16) and p[1] <= 1): raise ValueError("bad parameters")
    if fid not in (0, 1, 2, 3, 4): raise ValueError("bad parameters")
    return p

def _shuffle(d, k, bitmode, inverse):
    n = len(d); m = n // k; out = bytearray(n)
    if not bitmode:
        for b in range(k):
            for j in range(m):
                if inverse: out[j * k + b] = d[b * m + j]
                else: out[b * m + j] = d[j * k + b]
        out[m * k:] = d[m * k:]
        return bytes(out)
    m8 = m - m % 8; groups = m8 // 8
    for b in range(k):
        for i in range(8):
            for g in range(groups):
                plane = (b * 8 + i) * groups + g
                if not inverse:
                    v = 0
                    for t in range(8): v |= ((d[(8 * g + t) * k + b] >> i) & 1) << t
                    out[plane] = v
                else:
                    v = d[plane]
                    for t in range(8): out[(8 * g + t) * k + b] |= ((v >> t) & 1) << i
    out[m8 * k:] = d[m8 * k:]
    return bytes(out)

def _bcj_x86(d, inverse):
    b = bytearray(d); i = 0; n = len(b)
    while i + 5 <= n:
        if b[i] in (0xE8, 0xE9):                  # always consumes 5 bytes, converted or not (VFA2.md)
            if b[i + 4] in (0x00, 0xFF):
                v, = struct.unpack_from("<I", b, i + 1); pos = i + 5
                w = ((v - pos) if inverse else (v + pos)) & 0x1FFFFFF
                if w & 0x1000000: w |= 0xFE000000
                struct.pack_into("<I", b, i + 1, w)
            i += 5
        else:
            i += 1
    return bytes(b)

def _bcj_arm64(d, inverse):
    b = bytearray(d)
    for i in range(0, len(b) - 3, 4):
        insn, = struct.unpack_from("<I", b, i)
        if insn & 0xFC000000 == 0x94000000:
            imm = insn & 0x03FFFFFF; pc = i >> 2
            imm = ((imm - pc) if inverse else (imm + pc)) & 0x03FFFFFF
            struct.pack_into("<I", b, i, 0x94000000 | imm)
    return bytes(b)

def _filter(fid, params, data, inverse):
    p = _check(fid, params); d = bytes(data)
    if fid == 0: return d
    if fid == 1:
        s = p[0]; out = bytearray(d)
        if inverse:
            for i in range(s, len(out)): out[i] = (out[i] + out[i - s]) & 0xFF
        else:
            for i in range(len(out) - 1, s - 1, -1): out[i] = (d[i] - d[i - s]) & 0xFF
        return bytes(out)
    if fid == 2: return _shuffle(d, p[0], p[1], inverse)
    if fid == 3: return _bcj_x86(d, inverse)
    return _bcj_arm64(d, inverse)

def filter_fwd(fid, params, data) -> bytes: return _filter(fid, params, data, False)
def filter_inv(fid, params, data) -> bytes: return _filter(fid, params, data, True)

# ---------------------------------------------------------------- vulp-lz (coder 3) decoder and CDC (VFA2.md)

LZ_MINMATCH, LZ_MAXCODE = 4, 71

def _lz_value(code, bits):
    if code < 16: return code
    if code > LZ_MAXCODE: raise ValueError("corrupt encoded data")
    k = code - 16; hb = k // 2 + 4
    extra = bits(hb - 1)
    return ((2 | (k & 1)) << (hb - 1)) | extra

def lz_decode(payload, n: int) -> bytes:
    p = bytes(payload); ip = 0; out = bytearray(); rep = 1
    def bad(): raise ValueError("corrupt encoded data")
    def u32():
        nonlocal ip
        if len(p) - ip < 4: bad()
        v, = struct.unpack_from("<I", p, ip); ip += 4; return v
    def stream(count):
        nonlocal ip
        sz = u32()
        if len(p) - ip < sz: bad()
        d = tans_decode(p[ip:ip + sz], count); ip += sz; return d
    while len(out) < n:
        raw, nseq, nlit = u32(), u32(), u32()
        if raw == 0 or raw > n - len(out) or nlit > raw or nseq > (raw - nlit) // LZ_MINMATCH: bad()
        bend = len(out) + raw
        lits = stream(nlit); llc = stream(nseq); mlc = stream(nseq); ofc = stream(nseq)
        nbits = u32(); nbytes = (nbits + 7) >> 3
        if len(p) - ip < nbytes: bad()
        acc = int.from_bytes(p[ip:ip + nbytes], "little")
        if acc >> nbits: bad()                                  # padding bits must be zero
        pos = 0
        def bits(nb):
            nonlocal pos
            if nb > nbits - pos: bad()
            v = (acc >> pos) & ((1 << nb) - 1); pos += nb; return v
        lp = 0
        for i in range(nseq):
            ll = _lz_value(llc[i], bits); mv = _lz_value(mlc[i], bits); ov = _lz_value(ofc[i], bits)
            if ll > nlit - lp or ll > bend - len(out): bad()
            out += lits[lp:lp + ll]; lp += ll
            ml = mv + LZ_MINMATCH
            if ov: rep = ov
            if rep > len(out) or ml > bend - len(out): bad()
            start = len(out) - rep
            for k in range(ml): out.append(out[start + k])   # byte by byte: overlapping copies repeat the pattern
        if pos != nbits: bad()
        if nlit - lp != bend - len(out): bad()
        out += lits[lp:]
        ip += nbytes
    if ip != len(p): bad()
    return bytes(out)

def cdc(data, min_size, avg_log, max_size):
    gear = []; x = 0x9E3779B9
    for _ in range(256):
        x ^= (x << 13) & 0xFFFFFFFF; x ^= x >> 17; x ^= (x << 5) & 0xFFFFFFFF; gear.append(x)
    avg_log = max(1, min(30, avg_log)); cuts = []; h = 0; start = 0; d = bytes(data)
    for i, b in enumerate(d):
        h = ((h << 1) + gear[b]) & 0xFFFFFFFF
        ln = i - start + 1
        if (ln >= min_size and (h >> (32 - avg_log)) == 0) or ln >= max_size:
            cuts.append(i + 1); start = i + 1; h = 0
    if len(d) > start: cuts.append(len(d))
    return cuts

# ---------------------------------------------------------------- vulp-cm (coder 2, M5): context mixing
# A line-by-line transcription of vulp/vulp_cm.c (read that file for the description). Python's >> on a negative
# number is a floor, like asr32/asr64 there; 32-bit products are masked. Very slow (a few KB/s): it exists to check
# the C code bit for bit and to read small archives without the extension.

CM_NH = 9; CM_NI = CM_NH + 3; CM_MINLEN = 6; CM_MINBITS = 16; CM_MAXBITS = 24; CM_MODEL = 1
_SQ_T = (1, 2, 3, 6, 10, 16, 27, 45, 73, 120, 194, 310, 488, 747, 1101, 1546, 2047, 2549, 2994, 3348, 3607,
         3785, 3901, 3975, 4022, 4050, 4068, 4079, 4085, 4089, 4092, 4093, 4094)
_M32 = 0xFFFFFFFF
P_INIT = 1 << 31

def _squash(d):
    if d > 2047: d = 2047
    if d < -2047: d = -2047
    x = d + 2048; i = x >> 7; w = x & 127
    return (_SQ_T[i] * (128 - w) + _SQ_T[i + 1] * w + 64) >> 7

def _cm_tables():
    st = [0] * 4096; pi = 0
    for i in range(-2047, 2048):
        v = _squash(i)
        for j in range(pi, v + 1): st[j] = i
        pi = v + 1
    for j in range(pi, 4096): st[j] = 2047
    dt = [131072 // (2 * i + 3) for i in range(1024)]
    return st, dt

_CM_TABLES = None

def _hmix(a, b):
    h = ((a * 0x9E3779B1) ^ (((b + 0x7F4A7C15) & _M32) * 0x85EBCA6B)) & _M32
    h ^= h >> 15; h = (h * 0x2C1B3C6D) & _M32; h ^= h >> 13; h = (h * 0x297A2D39) & _M32; h ^= h >> 16
    return h

def _hist_n(s): return (s & 7) + ((s >> 3) & 7)

def _hist_up(s, bit):
    n0 = s & 7; n1 = (s >> 3) & 7
    if bit:
        if n1 < 7: n1 += 1
        if n0 > 2: n0 = n0 // 2 + 1
    else:
        if n0 < 7: n0 += 1
        if n1 > 2: n1 = n1 // 2 + 1
    return n0 | n1 << 3 | bit << 6

def _len_bucket(l): return l if l < 16 else 16 + min((l - 16) >> 3, 47)

def _wclamp(w): return (1 << 23) if w > (1 << 23) else -(1 << 23) if w < -(1 << 23) else w

class _CM:
    def __init__(self, tbits, buf):
        global _CM_TABLES
        if _CM_TABLES is None: _CM_TABLES = _cm_tables()
        self.st, self.dt = _CM_TABLES
        self.tbits = tbits; self.buf = buf
        self.t = [bytearray(1 << tbits) for _ in range(CM_NH)]
        self.smap = [[P_INIT] * 256 for _ in range(CM_NH)]
        self.base = [0] * CM_NH; self.h = [0] * CM_NH; self.spi = [0] * CM_NH
        self.o0 = [P_INIT] * 256; self.msm = [P_INIT] * 128
        self.mm = [0] * (1 << tbits)
        self.pos = 0; self.mptr = 0; self.mlen = 0; self.mexp = -1
        self.w = [[1 << 14] * CM_NI for _ in range(1024)]; self.w2 = [[1 << 14] * CM_NI for _ in range(256 * 8)]
        self.x = [0] * CM_NI; self.wsel = self.wsel2 = self.pm1 = self.pm2 = self.pmix = 0
        row = [_squash((j - 16) * 128) * 16 for j in range(33)]
        self.a1 = row * 256; self.a2 = row * 65536; self.a1i = self.a2i = 0
        self.c0 = 1; self.bitpos = 0; self.nib = 1
        self.c4 = self.c8 = self.word = self.word1 = 0; self.line0 = self.line1 = 0

    def slot_up(self, arr, i, bit, limit):
        v = arr[i]; n = v & 1023; p = v >> 10
        d = ((1 << 22) - 1 if bit else 0) - p
        if d >= 0: p += (d * self.dt[n]) >> 16
        else: p -= ((-d) * self.dt[n]) >> 16
        if n < limit: n += 1
        arr[i] = ((p << 10) | n) & _M32

    def set_bases(self):
        mask = ((1 << self.tbits) - 1) & ~15
        for i in range(CM_NH):
            h = _hmix(self.h[i], self.c0); chk = (h >> 24) | 1
            b0 = h & mask; b1 = b0 ^ 16; t = self.t[i]
            if t[b0] == chk: self.base[i] = b0; continue
            if t[b1] == chk: self.base[i] = b1; continue
            b = b0 if _hist_n(t[b0 + 1]) <= _hist_n(t[b1 + 1]) else b1
            t[b] = chk; t[b + 1:b + 16] = bytes(15)
            self.base[i] = b

    def byte_update(self, c):
        pos = self.pos; buf = self.buf
        self.c8 = ((self.c8 << 8) | (self.c4 >> 24)) & _M32
        self.c4 = ((self.c4 << 8) | c) & _M32
        c4 = self.c4; c8 = self.c8
        if 97 <= c <= 122 or 65 <= c <= 90: self.word = ((self.word ^ (c | 32)) * 0x01000193) & _M32
        elif self.word: self.word1 = self.word; self.word = 0
        if c == 10: self.line1 = self.line0; self.line0 = pos
        h = self.h
        h[0] = _hmix(c4 & 0xff, 1); h[1] = _hmix(c4 & 0xffff, 2); h[2] = _hmix(c4 & 0xffffff, 3)
        h[3] = _hmix(c4, 4); h[4] = _hmix(_hmix(c4, c8 & 0xffff), 5); h[5] = _hmix(self.word, 6)
        h[6] = _hmix(_hmix(self.word, self.word1), 7); h[7] = _hmix(_hmix(c4, c8 & 0xff), 8)
        col = pos - self.line0; above = self.line1 + col
        ab = buf[above] if above < self.line0 else 0
        h[8] = _hmix(_hmix(ab, col if col < 255 else 255), (c4 & 0xff) | 0x900)
        if self.mlen:
            if buf[self.mptr] == c: self.mlen += 1; self.mptr += 1
            else: self.mlen = 0
        if pos >= CM_MINLEN:
            hh = _hmix(c4, c8 & 0xffff) >> (32 - self.tbits)
            if not self.mlen:
                p = self.mm[hh]; l = 0
                if p:
                    while l < 64 and l < p and buf[p - 1 - l] == buf[pos - 1 - l]: l += 1
                    if l >= CM_MINLEN: self.mlen = l; self.mptr = p
            self.mm[hh] = pos
        if self.mlen > 65535: self.mlen = 65535

    def apm_p(self, t, pr, cx):
        s = self.st[pr] + 2048; lo = s >> 7; w = s & 127
        return cx * 33 + lo + (w >> 6), (t[cx * 33 + lo] * (128 - w) + t[cx * 33 + lo + 1] * w) >> 11

    def predict(self):
        st = self.st; x = self.x; lb = 0
        for i in range(CM_NH):
            si = self.base[i] + self.nib; self.spi[i] = si
            x[i] = st[self.smap[i][self.t[i][si]] >> 20]
        x[CM_NH] = st[self.o0[self.c0] >> 20]
        self.mexp = -1; x[CM_NH + 1] = 0
        if self.mlen:
            eb = self.buf[self.mptr] | 256
            if (eb >> (8 - self.bitpos)) == self.c0:
                self.mexp = (eb >> (7 - self.bitpos)) & 1
                lb = _len_bucket(self.mlen)
                x[CM_NH + 1] = st[self.msm[lb * 2 + self.mexp] >> 20]
        x[CM_NH + 2] = 256
        self.wsel = self.c0 + 256 * (0 if self.mexp < 0 else 1 if lb < 16 else 2 if lb < 32 else 3)
        self.wsel2 = (self.c4 & 0xff) * 8 + self.bitpos
        w = self.w[self.wsel]; w2 = self.w2[self.wsel2]
        s = sum(x[i] * w[i] for i in range(CM_NI)) >> 16
        s2 = sum(x[i] * w2[i] for i in range(CM_NI)) >> 16
        s = max(-2047, min(2047, s)); s2 = max(-2047, min(2047, s2))
        self.pm1 = _squash(s); self.pm2 = _squash(s2)
        self.pmix = _squash((s + s2) >> 1)
        self.a1i, p1 = self.apm_p(self.a1, self.pmix, self.c0)
        self.a2i, p2 = self.apm_p(self.a2, self.pmix, self.c0 | ((self.c4 & 0xff) << 8))
        p = (2 * self.pmix + p1 + p2 + 2) >> 2
        p = (p + p2 + 1) >> 1
        return 1 if p < 1 else 4095 if p > 4095 else p

    def update(self, bit):
        for i in range(CM_NH):
            t = self.t[i]; si = self.spi[i]; s = t[si]
            self.slot_up(self.smap[i], s, bit, 1023)
            t[si] = _hist_up(s, bit)
        self.slot_up(self.o0, self.c0, bit, 1023)
        if self.mexp >= 0:
            self.slot_up(self.msm, _len_bucket(self.mlen) * 2 + self.mexp, bit, 1023)
            if self.mexp != bit: self.mlen = 0
        err = ((bit << 12) - self.pm1) * 7; err2 = ((bit << 12) - self.pm2) * 7
        w = self.w[self.wsel]; w2 = self.w2[self.wsel2]; x = self.x
        for i in range(CM_NI):
            w[i] = _wclamp(w[i] + ((x[i] * err) >> 14)); w2[i] = _wclamp(w2[i] + ((x[i] * err2) >> 14))
        g = 65535 if bit else 0
        self.a1[self.a1i] += (g - self.a1[self.a1i]) >> 7
        self.a2[self.a2i] += (g - self.a2[self.a2i]) >> 7
        self.c0 = (self.c0 << 1) | bit; self.nib = (self.nib << 1) | bit; self.bitpos += 1
        if self.bitpos == 8:
            c = self.c0 & 255; self.pos += 1
            self.byte_update(c)
            self.c0 = 1; self.bitpos = 0; self.nib = 1; self.set_bases()
        elif self.bitpos == 4:
            self.nib = 1; self.set_bases()

def _cm_check(tbits, n):
    if not (CM_MINBITS <= tbits <= CM_MAXBITS) or n > _M32: raise ValueError("bad parameters")

def cm_encode(data, tbits=22):
    """Same output as the C encoder; None if it would not fit in len(data) + 4096 bytes (like _vulp.cm_encode)."""
    d = bytes(data); _cm_check(tbits, len(d)); m = _CM(tbits, d); m.set_bases()
    x1 = 0; x2 = _M32; out = bytearray(); cap = len(d) + 4096
    for byte in d:
        for b in range(7, -1, -1):
            bit = (byte >> b) & 1; p = m.predict()
            r = (x2 - x1) & _M32; xm = (x1 + (r >> 12) * p + (((r & 0xfff) * p) >> 12)) & _M32
            if bit: x2 = xm
            else: x1 = (xm + 1) & _M32
            m.update(bit)
            while ((x1 ^ x2) & 0xff000000) == 0:
                out.append(x2 >> 24); x1 = (x1 << 8) & _M32; x2 = ((x2 << 8) | 255) & _M32
    for _ in range(4): out.append(x1 >> 24); x1 = (x1 << 8) & _M32
    return bytes(out) if len(out) <= cap else None

def cm_decode(payload, n: int, tbits: int) -> bytes:
    p = bytes(payload); _cm_check(tbits, n)
    if len(p) < 4: raise ValueError("corrupt encoded data")
    out = bytearray(n); m = _CM(tbits, out); m.set_bases()
    x1 = 0; x2 = _M32; x = int.from_bytes(p[:4], "big"); ip = 4
    for i in range(n):
        c = 0
        for b in range(7, -1, -1):
            pr = m.predict()
            r = (x2 - x1) & _M32; xm = (x1 + (r >> 12) * pr + (((r & 0xfff) * pr) >> 12)) & _M32
            bit = 1 if x <= xm else 0
            if bit: x2 = xm
            else: x1 = (xm + 1) & _M32
            c = (c << 1) | bit
            if b == 0: out[i] = c
            m.update(bit)
            while ((x1 ^ x2) & 0xff000000) == 0:
                if ip >= len(p): raise ValueError("corrupt encoded data")
                x1 = (x1 << 8) & _M32; x2 = ((x2 << 8) | 255) & _M32; x = ((x << 8) | p[ip]) & _M32; ip += 1
    if ip != len(p): raise ValueError("corrupt encoded data")
    return bytes(out)

# ---------------------------------------------------------------- vulp-stl (coder 4): binary STL meshes
# A transcription of vulp/vulp_stl.c (read that file for the description), encoder and decoder in one like there.
# Python integers do not overflow, so only products of 32-bit hashes are masked. Slow (about 10 KB/s).

STL_MAXDEC = 5; STL_MAXRAW = 1 << 28
_WALK = 64; _ORD_MAX = 0x7FFFFFFF; _DEC_MAX = 1 << 40

def _hm(a, b):
    h = ((a * 0x9E3779B1) ^ (((b + 0x7F4A7C15) & _M32) * 0x85EBCA6B)) & _M32
    h ^= h >> 15; h = (h * 0x2C1B3C6D) & _M32
    return h ^ (h >> 13)

def _bad(): raise ValueError("corrupt encoded data")

def _ord(b): return -(b & 0x7fffffff) if b >> 31 else b
def _unord(o): return 0x80000000 | -o if o < 0 else o

def _dec_to_f32(p10, k):
    """The f32 nearest to k / p10, ties to even."""
    if not k: return 0
    s = 0x80000000 if k < 0 else 0; a = abs(k); e = 0
    while a < 1 << 62: a <<= 1; e -= 1
    q, r = divmod(a, p10); sh = q.bit_length() - 24
    rem = q & ((1 << sh) - 1); half = 1 << (sh - 1); q >>= sh
    if rem > half or (rem == half and (r or q & 1)): q += 1
    if q >> 24: q >>= 1; sh += 1
    return s | (e + sh + 150) << 23 | (q & 0x7fffff)

def _f32_to_dec(p10, b):
    if not b & 0x7f800000: return 0
    e = ((b >> 23) & 255) - 150; m = ((b & 0x7fffff) | 0x800000) * p10
    if e >= 0: m = _DEC_MAX if e > 20 else m << e
    else: m = 0 if e < -62 else (m + (1 << (-e - 1))) >> -e
    m = min(m, _DEC_MAX)
    return -m if b >> 31 else m

def _f32_to_fix(b, k):
    if not b & 0x7f800000: return 0
    e = ((b >> 23) & 255) - 150 + k; m = (b & 0x7fffff) | 0x800000
    if e >= 0: m = 1 << 61 if e > 36 else m << e
    else: m = 0 if e < -40 else m >> -e
    return -m if b >> 31 else m

def _fix_to_f32(v):
    if not v: return 0
    s = 0x80000000 if v < 0 else 0; a = abs(v); sh = a.bit_length() - 24
    if sh > 0:
        a = (a + (1 << (sh - 1))) >> sh
        if a >> 24: a >>= 1; sh += 1
    else: a <<= -sh
    return s | (sh + 110) << 23 | (a & 0x7fffff)

def _isqrt(v):
    if v < 2: return v
    x = 1 << ((v.bit_length() + 1) >> 1)
    while True:
        y = (x + v // x) >> 1
        if y >= x: return x
        x = y

def _stl_normal(p):
    """(normal as f32 bits, the same in 2^-40 units) of the triangle p."""
    mx = max((c >> 23) & 255 for v in p for c in v); kk = 154 - mx
    f = [[_f32_to_fix(c, kk) for c in v] for v in p]
    u = [f[1][i] - f[0][i] for i in range(3)]; v = [f[2][i] - f[0][i] for i in range(3)]
    n = [u[1] * v[2] - u[2] * v[1], u[2] * v[0] - u[0] * v[2], u[0] * v[1] - u[1] * v[0]]
    mg = max(abs(x) for x in n)
    if not mg: return (0, 0, 0), [0, 0, 0]
    s = mg.bit_length() - 30
    n = [x >> s if s > 0 else x << -s for x in n]
    ln = _isqrt(sum(x * x for x in n) << 2); fx = []
    for x in n: q = (abs(x) << 41) // ln; fx.append(-q if x < 0 else q)
    return tuple(_fix_to_f32(x) for x in fx), fx

class _STL:
    """data: the bytes to encode, or None to decode payload."""
    def __init__(self, data, payload, dec, prefix, nt, n):
        global _CM_TABLES
        if _CM_TABLES is None: _CM_TABLES = _cm_tables()
        self.st, self.dt = _CM_TABLES
        self.enc = data is not None; self.data = data; self.dec = dec; self.p10 = 10 ** dec
        self.prefix, self.nt, self.n = prefix, nt, n
        self.x1 = 0; self.x2 = _M32; self.out = bytearray()       # encoder: the payload; decoder: the data
        self.pay = payload; self.x = 0; self.ip = 0
        if not self.enc: self.x = int.from_bytes(payload[:4], "big"); self.ip = 4
        self.tbits = min(22, max(14, nt.bit_length() + 2)); self.pbits = self.tbits - 2
        self.t = {}; self.w = {}                                  # sparse: missing slots have their initial value
        self.v = []; self.eo = []; self.ei = []; self.index = {}  # eo/ei: open edges per vertex, newest last
        self.seen = {}; self.seen_n = {}
        self.lastnb = self.hist = self.pat = self.kh = self.nh = self.attr = 0
        self.eq = [0] * 3; self.pvv = [0] * 2; self.prs = [0] * 3; self.nbh = [0] * 3; self.inexact = [0] * 3; self.nb2 = [0] * 3
        self.p1 = [0] * 3; self.p2 = [0] * 3; self.pn = (0, 0, 0)

    def bit(self, bit, cx, ms):
        sh = 32 - self.tbits; t = self.t; st = self.st; idx = []; x = []
        w = self.w.get(ms)
        if w is None: w = self.w[ms] = [20000] * 6 + [0]
        dot = 256 * w[6]
        for i, c in enumerate(cx):
            h = (c * 0x297A2D39) & _M32; h ^= h >> 16
            j = ((h + i * 0x3C6EF35F) & _M32) >> sh; idx.append(j)
            s = st[t.get(j, P_INIT) >> 20]; x.append(s); dot += s * w[i]
        p = min(4095, max(1, _squash(max(-2047, min(2047, dot >> 16)))))
        r = self.x2 - self.x1; xm = self.x1 + (r >> 12) * p + (((r & 0xfff) * p) >> 12)
        if not self.enc: bit = self.x <= xm
        bit = 1 if bit else 0
        if bit: self.x2 = xm
        else: self.x1 = xm + 1
        while (self.x1 ^ self.x2) & 0xff000000 == 0:
            if self.enc: self.out.append(self.x2 >> 24)
            else:
                if self.ip >= len(self.pay): _bad()
                self.x = ((self.x << 8) | self.pay[self.ip]) & _M32; self.ip += 1
            self.x1 = (self.x1 << 8) & _M32; self.x2 = ((self.x2 << 8) | 255) & _M32
        err = ((bit << 12) - p) * 6
        for i, j in enumerate(idx):
            w[i] = _wclamp(w[i] + ((x[i] * err + (1 << 13)) >> 14))
            s = t.get(j, P_INIT); n = s & 1023; q = s >> 10; d = ((1 << 22) - 1 if bit else 0) - q
            q = q + ((d * self.dt[n]) >> 16) if d >= 0 else q - ((-d * self.dt[n]) >> 16)
            t[j] = q << 10 | (n + 1 if n < 255 else n)
        w[6] = _wclamp(w[6] + ((256 * err + (1 << 13)) >> 14))
        return bit

    def num(self, v, id, a, b, c):
        m = abs(v); nb = m.bit_length() if self.enc else 0; node = 1
        for i in range(5, -1, -1):
            k = _hm(id, node); kab = _hm(_hm(k, a), b)
            node = node * 2 + self.bit((nb >> i) & 1, (k, _hm(k, a + 1), _hm(k, b + 0x1000), _hm(k, c + 0x2000), kab, _hm(kab, c)), id * 64 + node)
        nb = node & 63
        if nb > 44: _bad()
        self.lastnb = nb
        if not nb: return 0
        k = _hm(id, 0x5000); r = 1
        neg = self.bit(v < 0, (k, _hm(k, nb), _hm(k, a + 1), _hm(k, c + 0x2000)), 2048 + id)
        for i in range(nb - 2, -1, -1):
            t = nb - 2 - i; bit = (m >> i) & 1; k = _hm(_hm(id, 0x6000 + nb), i)
            if t < 4: kr = _hm(k, r); bit = self.bit(bit, (k, kr, _hm(kr, neg), _hm(kr, a)), 2100 + t)
            else: bit = self.bit(bit, (k,), 2110 + min(i, 20))
            r = r * 2 + bit
        return -r if neg else r

    def efind(self, a, b):
        for e in self.eo[a][:-_WALK - 1:-1]:
            if e[1] == b: return e
        return None

    def coord(self, v, i): return _f32_to_dec(self.p10, self.v[v][i]) if self.dec else _ord(self.v[v][i])

    def vertex(self, j, id, first, vv):
        limit = _DEC_MAX if self.dec else _ORD_MAX; nv = len(self.v); hm = _hm; out = []
        A = id[j - 1] if j else self.p1[2] if nv else None
        B = id[0] if j == 2 else None if first else self.p1[1]; C = None
        if j == 2:
            e = self.efind(id[1], id[0])
            if e: C = e[2]
        kind = (1 if C is not None else 0) if j == 2 else 2; pc = 0; pb = self.pbits
        for i in range(3):
            a = self.coord(A, i) if A is not None else 0
            b = self.coord(B, i) if B is not None else a
            alt = (a, b, self.coord(C, i) if C is not None else self.coord(nv - 1, i) if nv else b)
            p = ((a + b - alt[2]) * 3 + ((a + b) >> 1)) >> 2 if C is not None else (a + b) >> 1 if j == 2 else a
            val = 0; hit = 0; eq = self.eq[i]; x = 0
            if self.enc: val = _f32_to_dec(self.p10, vv[i]) if self.dec else _ord(vv[i])
            for k in range(3):
                if alt[k] in alt[:k]: continue
                h = hm(hm(7, k), j); hi = hm(h, i)
                hit = self.bit(val == alt[k], (hi, hm(h, eq & 0xff), hm(hi, pc), hm(hm(h, eq & 15), pc)), 3100 + k * 3 + i)
                if hit: x = alt[k]; break
            pc = pc * 4 + (k + 1 if hit else 0); self.eq[i] = (eq << 2 | (k + 1 if hit else 0)) & _M32
            prs = self.prs
            h1 = hm(hm(i, self.pvv[0]), self.pvv[1]) >> (32 - pb)
            h2 = (hm(hm(hm(i, prs[0] & _M32), prs[1] & _M32), prs[2] & _M32) >> (32 - pb)) + (1 << pb)
            h3 = (hm(hm(i, a & _M32), 7) >> (32 - pb)) + (2 << pb)
            if not hit:
                cv = (self.seen.get(h1, 0), a + self.seen.get(h2, 0), self.seen.get(h3, 0)); kh = self.kh
                for k in range(3):
                    if cv[k] in cv[:k]: continue
                    h = hm(17, k); hi = hm(h, i)
                    hit = self.bit(val == cv[k], (hi, hm(h, kh & 0xff), hm(hi, kh & 0xfff), hm(hm(h, pc), kh & 15)), 3150 + k * 3 + i)
                    if hit: x = cv[k]; break
                self.kh = (kh << 2 | (k + 1 if hit else 0)) & _M32
                if not hit:
                    x = p + self.num(val - p, 8 + kind * 3 + i, self.nbh[i], self.nbh[i - 1] if i else 64, int(C is not None))
                    self.nbh[i] = self.lastnb
            if abs(x) > limit: _bad()
            self.seen[h1] = x; self.seen[h2] = x - a; self.seen[h3] = x
            self.pvv = [x & _M32, self.pvv[0]]; self.prs = [x - a, prs[0], prs[1]]
            if self.dec:
                f = _ord(_dec_to_f32(self.p10, x)); d = _ord(vv[i]) - f if self.enc else 0; h = hm(9, i)
                no = self.bit(d != 0, (h, hm(h, self.inexact[i]), hm(9, hit + 77), hm(h, hm(x & _M32, 5))), 3120)
                self.inexact[i] = (self.inexact[i] * 2 + no) & 255
                x = f + self.num(d, 20, i, 0, 0) if no else f
                if abs(x) > _ORD_MAX: _bad()
            o = _unord(x)
            if not o: o = self.bit(vv[i] >> 31 if self.enc else 0, (hm(11, i),), 3121) << 31
            out.append(o)
        return tuple(out)

    def normal_code(self, nn, vv, near):
        hm = _hm; g, fx = _stl_normal(vv); pb = self.pbits
        vh = lambda v: hm(hm(v[0], v[1]), v[2])
        g1 = hm(vh(self.pn), 1) >> (32 - pb); g2 = (hm(vh(g), 2) >> (32 - pb)) + (1 << pb); c = []
        for q in (self.pn, g, *near, self.seen_n.get(g2, (0, 0, 0)), self.seen_n.get(g1, (0, 0, 0))):
            if q not in c: c.append(q)
        for k, q in enumerate(c):
            close = max(min(41, abs(_f32_to_fix(q[i], 40) - fx[i]).bit_length()) for i in range(3))
            h = hm(13, k); hc = hm(h, close)
            if self.bit(q == nn, (h, hm(h, self.nh & 0xff), hc, hm(hc, self.nh & 15)), 3130 + k):
                nn = q; self.nh = (self.nh << 3 | ((k + 1) & 7)) & _M32; break
        else:
            self.nh = (self.nh << 3) & _M32; big = 0
            for i in (1, 2):
                if abs(fx[i]) > abs(fx[big]): big = i
            o = ((big + 1) % 3, (big + 2) % 3, big)
            sc = min(max(abs(_ord(vv[k][i]) - _ord(vv[(k + 1) % 3][i])) for i in range(3)).bit_length() for k in range(3))
            src = nn; nn = [0, 0, 0]
            for k in range(3):
                pd = fx[o[k]]
                if k == 2:
                    a = _f32_to_fix(nn[o[0]], 30); b = _f32_to_fix(nn[o[1]], 30); one = 1 << 60
                    if abs(a) <= 1 << 30 and abs(b) <= 1 << 30 and a * a + b * b < one:
                        pd = _isqrt((one - a * a - b * b) << 2) << 9
                        if fx[big] < 0: pd = -pd
                pf = _fix_to_f32(pd); ex = (pf >> 23) & 255; want = src[o[k]] if self.enc else 0
                r = _ord(pf) + self.num(_ord(want) - _ord(pf), 24 + k, sc if k < 2 else self.nb2[2],
                                        self.nb2[k - 1] if k else self.nb2[0] + 64, max(0, ex - 104))
                self.nb2[k] = self.lastnb
                if abs(r) > _ORD_MAX: _bad()
                f = _unord(r)
                if not f: f = self.bit(want >> 31, (hm(12, k),), 3122) << 31
                nn[o[k]] = f
            nn = tuple(nn)
        self.seen_n[g1] = self.seen_n[g2] = self.pn = nn
        return nn

    def plain(self, pos, n):
        b1 = b2 = 0
        for i in range(pos, pos + n):
            c = self.data[i] if self.enc else 0; node = 1
            for k in range(7, -1, -1):
                h = _hm(21, node); h1 = _hm(h, b1)
                node = node * 2 + self.bit((c >> k) & 1, (h, h1, _hm(h1, b2)), 3142 + (k == 7))
            b2 = b1; b1 = node & 255
            if not self.enc: self.out.append(b1)

    def mesh(self):
        hm = _hm; nn = (0, 0, 0); src = [(0, 0, 0)] * 3; a = 0; rec = struct.Struct("<12IH")
        for t in range(self.nt):
            if self.enc:
                f = rec.unpack_from(self.data, self.prefix + 50 * t); nn = f[:3]; src = [f[3:6], f[6:9], f[9:12]]; a = f[12]
            id = []; vv = []
            for j in range(3):
                c = []; nv = len(self.v)
                def cand(v, typ):
                    if v < nv and len(c) < 14 and all(v != q[0] for q in c): c.append((v, typ))
                want = self.index.get(src[j]) if self.enc else None
                if j == 1:
                    for i, e in enumerate(self.ei[id[0]][:-5:-1]): cand(e[0], i)
                if j == 2:
                    for i, e in enumerate(self.eo[id[0]][:-5:-1]): cand(e[1], i)
                    for i, e in enumerate(self.ei[id[1]][:-5:-1]): cand(e[0], 4 + i)
                if t:
                    for i in range(3): cand(self.p1[i], 8 + i)
                    if j: cand(id[j - 1] + 1, 11)
                    cand(self.p1[j] + 1, 12)
                    if t > 1:
                        for i in range(3): cand(self.p2[i], 13 + i)
                c = [q for q in c if q[0] not in id]
                h = hm(j, 1); hc = hm(h, c[0][1] if c else 99)
                new = self.bit(want is None, (h, hm(h, self.hist & 0xfff), hm(h, self.hist & 0xffffff), hm(hc, self.hist & 63),
                                              hm(hc, self.pat & 0xffff), hm(hm(h, len(c)), self.pat)), 3000 + j)
                self.hist = (self.hist << 1 | new) & _M32
                if new:
                    self.pat = (self.pat << 4 | 14) & _M32
                    v = self.vertex(j, id, t == 0, src[j]); got = nv
                    self.v.append(v); self.eo.append([]); self.ei.append([])
                    if self.enc: self.index[v] = got
                else:
                    got = None
                    for i, (q, typ) in enumerate(c):
                        h = hm(hm(j, 2), typ); hi = hm(h, i)
                        if self.bit(q == want, (h, hi, hm(h, self.pat & 0xff), hm(hi, self.pat & 0xfff), hm(hi, self.pat),
                                                hm(hi, self.hist & 0x1ff)), 3010 + j * 16 + typ):
                            got = q; self.pat = (self.pat << 4 | typ) & _M32; break
                    if got is None:
                        frm = id[j - 1] if j else self.p1[0]; self.pat = (self.pat << 4 | 15) & _M32
                        got = frm + self.num(want - frm if self.enc else 0, 1 + j, self.lastnb, self.pat & 0xff, 0)
                        if not 0 <= got < nv: _bad()
                    v = self.v[got]
                id.append(got); vv.append(v)
            near = []; closed = []
            for j in range(3):
                e = self.efind(id[(j + 1) % 3], id[j]); closed.append(e is not None)
                if e is not None:
                    near.append(e[3])
                    for lst in (self.eo[e[0]], self.ei[e[1]]): del lst[next(i for i, q in enumerate(lst) if q is e)]
            n = self.normal_code(nn, vv, near)
            for j in range(3):
                if not closed[j]:
                    e = (id[j], id[(j + 1) % 3], id[(j + 2) % 3], n); self.eo[e[0]].append(e); self.ei[e[1]].append(e)
            if self.bit(a == self.attr, (14,), 3140): at = self.attr
            else:
                node = 1
                for i in range(15, -1, -1): node = node * 2 + self.bit((a >> i) & 1, (hm(15, node),), 3141)
                at = node & 0xffff
            self.attr = at; self.p2 = self.p1; self.p1 = id
            if not self.enc: self.out += rec.pack(*n, *vv[0], *vv[1], *vv[2], at)

    def run(self):
        end = self.prefix + 50 * self.nt
        self.plain(0, self.prefix); self.mesh(); self.plain(end, self.n - end)
        return self

def _stl_check(n, dec, prefix, nt):
    if not 0 <= dec <= STL_MAXDEC or not 0 <= n <= STL_MAXRAW or prefix < 0 or nt < 0 or prefix + 50 * nt > n:
        raise ValueError("bad parameters")

def stl_encode(data, dec, prefix, nt):
    """Same output as the C encoder; None if it would not fit in len(data) + 4096 bytes (like _vulp.stl_encode)."""
    d = bytes(data); _stl_check(len(d), dec, prefix, nt)
    z = _STL(d, None, dec, prefix, nt, len(d)).run(); out = z.out + z.x1.to_bytes(4, "big")
    return bytes(out) if len(out) <= len(d) + 4096 else None

def stl_decode(payload, n: int, dec: int, prefix: int, nt: int) -> bytes:
    p = bytes(payload); _stl_check(n, dec, prefix, nt)
    if len(p) < 4: _bad()
    z = _STL(None, p, dec, prefix, nt, n).run()
    if z.ip != len(p): _bad()
    return bytes(z.out)

# ---------------------------------------------------------------- vulp-obj (coder 5): meshes written as text (OBJ)
# A transcription of the decoder in vulp/vulp_obj.c (read that file for the description). The encoder's parser and its
# choice of formats are not part of the format, so there is no encoder here. Slow (about 20 KB/s).

OBJ_MAXRAW = 1 << 28
_OBJ_LIM = 10 ** 18; _OBJ_F32_LIM = 0x7f7fffff; _OBJ_ONE = 1 << 30; _OBJ_HEAD = 26
_FIXED, _FREE, _F32 = 0, 1, 2
_LIT, _ROWV, _ROWT, _ROWN, _ROWF, _ROWL = range(6)
_EXC, _NEG0 = 1, 2
_PRINT_F, _SHORTEST = 0, 18

def _h64(v): v &= (1 << 64) - 1; return _hm(v & _M32, v >> 32)

def _put_dec(s, dec, strip, pt0, neg0):
    a = abs(s); sign = "-" if s < 0 or (neg0 and not s) else ""
    if strip:
        if not a: dec = 0
        while dec > 0 and a % 10 == 0: a //= 10; dec -= 1
    b = str(a).rjust(dec + 1, "0")
    if dec: b = b[:-dec] + "." + b[-dec:]
    return sign + b + (".0" if pt0 and not dec else "")

def _put_f32(b, prt, pt0):
    """The f32 with bits b as text; None if the format has no plain decimal for it."""
    e = (b >> 23) & 255; fb = 150 - e; m = (b & 0x7fffff) | 0x800000; sign = "-" if b >> 31 else ""
    if not b & 0x7fffffff: return sign + "0" + (".000000" if prt == _PRINT_F else ".0" if pt0 else "")
    if not e: m &= 0x7fffff
    if fb < -16: return None
    if fb <= 0: I = m << -fb; F = 0; fb = 1
    elif fb > 60:
        if prt != _PRINT_F: return None
        I = F = 0; fb = 1
    else: I = m >> fb; F = m & ((1 << fb) - 1)
    if prt != _PRINT_F and not I and fb > 37: return None
    half = 1 << (fb - 1); d = [0] + ([int(c) for c in str(I)] if I else []); dot = len(d); sig = dot - 1
    if prt not in (_PRINT_F, _SHORTEST) and sig > prt: return None
    q = 0
    while True:
        if q == 6 if prt == _PRINT_F else prt != _SHORTEST and sig == prt: break
        if prt == _SHORTEST:
            if sig and (2 * half - F if F > half else F) <= (5 ** q - 1) >> (30 - q): break
            if q == 26: return None
        F *= 10; d.append(F >> fb); F &= 2 * half - 1
        if sig or d[-1]: sig += 1
        if len(d) > 60: return None
        q += 1
    if F > half or (F == half and d[-1] & 1):
        i = len(d) - 1
        while d[i] == 9: d[i] = 0; i -= 1
        d[i] += 1
    if prt != _PRINT_F:
        if prt != _SHORTEST and dot - 1 == prt and d[0]: return None
        while len(d) > dot and not d[-1]: d.pop()
    whole = "".join(map(str, d[0 if d[0] else 1:dot])) or "0"; frac = "".join(map(str, d[dot:]))
    return sign + whole + ("." + frac if frac else ".0" if pt0 else "")

def _div_round(v, u): return (v + u // 2) // u if v >= 0 else -((u // 2 - v) // u)

def _quot(a, b): return a // b if a >= 0 else -(-a // b)      # C's division, towards zero

def _howfar(d): b = d.bit_length(); return 0 if b < 4 else 1 if b < 15 else 2 if b < 21 else 3 if b < 24 else 4 if b < 28 else 5

def _scale(v, sh): return v >> sh if sh > 0 else v << -sh

def _top(v): return max(abs(x) for x in v).bit_length()

def _unit(v):
    t = _top(v)
    if not t: return [0, 0, 0]
    n = [_scale(x, t - 30) for x in v]; ln = _isqrt(sum(x * x for x in n) << 2)
    return [-((-x << 31) // ln) if x < 0 else (x << 31) // ln for x in n]

def _cross(a, b): return [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]]

def _angle(a, b):
    c = _cross(a, b); dot = a[0] * b[0] + a[1] * b[1] + a[2] * b[2]; s = max(abs(dot).bit_length(), _top(c))
    if not s: return 0
    s -= 30; c = [_scale(x, s) for x in c]
    x = abs(_scale(dot, s)); ln = _isqrt(sum(v * v for v in c))
    if not x and not ln: return 0
    t = (ln << 30) // x if ln <= x else (x << 30) // ln
    t2 = t * t >> 30; r = -12585547
    for k in (56536074, -125018824, 207815708, -357151740, 1073717407): r = k + (r * t2 >> 30)
    r = r * t >> 30
    if ln > x: r = 1686629713 - r
    return 3373259426 - r if dot < 0 else r

class _ObjFmt:
    def __init__(self, b):
        self.kind, self.dec, self.pad = b[0], b[1], b[2]; self.prt = b[3] & 127; self.pt0 = b[3] >> 7
        if self.kind == _F32: ok = self.prt <= _SHORTEST and not self.dec and not self.pad
        else: ok = self.kind <= _FREE and self.dec <= 18 and self.pad <= self.dec and not self.prt and (self.kind == _FIXED or not self.pad)
        if not ok: _bad()

    def to_s(self, v):                       # v / 2^30 as a number of this format
        if self.kind == _F32: return _ord(_fix_to_f32_30(v))
        d = self.dec - self.pad; e = min(d, 8); v = (v * 10 ** e + (1 << 29)) >> 30
        if d > e: v = (-_OBJ_LIM if v < 0 else _OBJ_LIM) if abs(v) > _OBJ_LIM // 10 ** (d - e) else v * 10 ** (d - e)
        return v

    def from_s(self, s):                     # and back
        lim = 1 << 34
        if self.kind == _F32: s = _f32_to_fix(_unord(s) if s else 0, 30)
        else:
            d = self.dec - self.pad; e = min(d, 8); s = _quot(s, 10 ** (d - e))
            s = (-lim if s < 0 else lim) if abs(s) >= 1 << 33 else _quot(s * _OBJ_ONE, 10 ** e)
        return max(-lim, min(lim, s))

def _fix_to_f32_30(v):                       # the f32 nearest to v / 2^30, halves away from 0
    b = _fix_to_f32(v)
    return b + (10 << 23) if v else 0

class _ObjGroup:
    def __init__(self, f, nc):
        self.f = f; self.nc = nc; self.n = 0; self.kh = self.pc = 0; self.pv = [0, 0]; self.ps = [0, 0, 0]
        self.eq = [0] * 8; self.nbh = [0] * 8; self.eh = [0] * 8; self.dh = [0] * 8

    def val(self, i): return 0 if self.fl[i] & _EXC else self.s[i]

class _ObjTpl:
    """What a template is, from its text: 1 stands for a number, 2 for a minus sign and a number that counts back."""
    def __init__(self, s, syntax=0):
        self.s = s; self.type = _LIT; self.nn = self.nc = self.k = self.tx = self.nx = 0; self.rel = False
        marks = [c for c in s if c in (1, 2)]; c = self.nn = len(marks)
        if not c: return
        N = marks[0]; m = bytes((N,)); self.rel = N == 2
        if len(set(marks)) > 1 or len(s) < 4 or c > 765 or (self.rel and s[0] not in b"fl"): _bad()
        if s[:1] == b"v" and m + m in s[2:]: _bad()
        if syntax:
            t = s.lstrip(b" \t\r\n"); self.type = _ROWV if t[:8] == b"<vertex " and len(t) > 8 else _ROWF if t[:10] == b"<triangle " and len(t) > 10 else _LIT
            self.nn = self.nc = 3; self.k = 1
            if self.type == _LIT or c != 3 or N != 1 or s.count(b'"\1"') != 3: _bad()
        elif s[:2] == b"l ":
            self.type = _ROWL; self.k = 1; self.nc = c
            if m + m in s[2:] or c > 255: _bad()
        elif s[:2] in (b"v ", b"v\t"):
            self.type = _ROWV
            if not 3 <= c <= 11: _bad()
        elif s[:3] == b"vt ":
            self.type = _ROWT
            if c > 8: _bad()
        elif s[:3] == b"vn ":
            self.type = _ROWN
            if c != 3: _bad()
        elif s[:2] == b"f ":
            self.type = _ROWF; shape = 0; i = 2
            while i < len(s):
                if s[i] == 47: _bad()
                if s[i] == N:
                    for q, t in ((4, m + b"/" + m + b"/" + m), (2, m + b"/" + m), (3, m + b"//" + m), (5, m + b"/"), (1, m)):
                        if s.startswith(t, i): break
                    i += len(t) - 1
                    if s[i + 1:i + 2] == m or (shape and q != shape): _bad()
                    shape = q; self.nc += 1
                i += 1
            self.k = {1: 1, 5: 1, 4: 3}.get(shape, 2); self.tx = int(shape in (2, 4)); self.nx = {3: 1, 4: 2}.get(shape, 0)
            if not 3 <= self.nc <= 255: _bad()
        else: _bad()

class _OBJ:
    def __init__(self, p, n):
        global _CM_TABLES
        if _CM_TABLES is None: _CM_TABLES = _cm_tables()
        self.p = p; self.n = n; nrec = int.from_bytes(p[:4], "little")
        if nrec > n or p[4] > 3 or p[5] > 1: _bad()
        self.syntax = p[5]; self.nrec = nrec; self.welded = p[4] & 1; self.rawn = p[4] >> 1; self.g = []
        for k in range(4):
            q = p[6 + 5 * k:11 + 5 * k]
            if q[4] > 8 or (k in (0, 2) and q[4] != 3): _bad()
            self.g.append(_ObjGroup(_ObjFmt(q), q[4]))
        b = (n // 60).bit_length() + 3; tb = max(14, min(22, b)); self.sh = 32 - tb; self.pbits = tb - 2
        self.t = {}; self.seen = {}; self.w = {}; self.cx = [0] * 6; self.lastnb = 0
        self.st, self.dt = _CM_TABLES
        self.x1 = 0; self.x2 = _M32; self.x = int.from_bytes(p[26:30], "big"); self.ip = 30
        self.ntxt = 0; self.tpl = []; self.rec = []; self.nf = 0

    # ---- decisions
    def bit(self, nc, ms):
        """The next bit, from contexts self.cx[:nc] and mixer weights ms. Missing table entries are at their start."""
        t = self.t; st = self.st; sh = self.sh; cx = self.cx; at = []; x = []
        w = self.w.get(ms)
        if w is None: w = self.w[ms] = [20000] * 6 + [0]
        dot = 256 * w[6]
        for i in range(nc):
            h = (cx[i] * 0x297A2D39) & _M32; h ^= h >> 16; h = ((h + i * 0x3C6EF35F) & _M32) >> sh
            y = st[t.get(h, 0x80000000) >> 20]; at.append(h); x.append(y); dot += y * w[i]
        dot >>= 16; p = min(4095, max(1, _squash(max(-2047, min(2047, dot)))))
        r = self.x2 - self.x1; xm = self.x1 + (r >> 12) * p + (((r & 0xfff) * p) >> 12)
        bit = 1 if self.x <= xm else 0
        if bit: self.x2 = xm
        else: self.x1 = xm + 1
        while not (self.x1 ^ self.x2) & 0xff000000:
            if self.ip >= len(self.p): _bad()
            self.x = ((self.x << 8) | self.p[self.ip]) & _M32; self.ip += 1
            self.x1 = (self.x1 << 8) & _M32; self.x2 = ((self.x2 << 8) | 255) & _M32
        err = ((bit << 12) - p) * 6; goal = (1 << 22) - 1 if bit else 0
        for i in range(nc):
            v = t.get(at[i], 0x80000000); n = v & 1023; q = v >> 10; d = goal - q; w[i] = _wclamp(w[i] + ((x[i] * err + 8192) >> 14))
            q += (d * self.dt[n]) >> 16 if d >= 0 else -((-d * self.dt[n]) >> 16)
            t[at[i]] = q << 10 | (n + 1 if n < 255 else n)
        w[6] = _wclamp(w[6] + ((256 * err + 8192) >> 14))
        return bit

    def num(self, id, a, b, c):
        hm = _hm; cx = self.cx; node = 1
        for _ in range(6):
            k = hm(id, node); cx[0] = k; cx[1] = hm(k, a + 1); cx[2] = hm(k, b + 0x1000); cx[3] = hm(k, c + 0x2000)
            cx[4] = hm(hm(k, a), b); cx[5] = hm(cx[4], c)
            node = node * 2 + self.bit(6, id * 64 + node)
        nb = node & 63
        if nb > 61: _bad()
        self.lastnb = nb
        if not nb: return 0
        k = hm(id, 0x5000); cx[0] = k; cx[1] = hm(k, nb); cx[2] = hm(k, a + 1); cx[3] = hm(k, c + 0x2000)
        neg = self.bit(4, 2700 + id); r = 1; h = hm(id, 0x6000 + nb)
        for i in range(nb - 2, -1, -1):
            t = nb - 2 - i; cx[0] = k = hm(h, i)
            if t < 4:
                cx[1] = hm(k, r & _M32); cx[2] = hm(cx[1], neg); cx[3] = hm(cx[1], a)
                r = r * 2 + self.bit(4, 2750 + t)
            else: r = r * 2 + self.bit(1, 2760 + min(i, 40))
        return -r if neg else r

    def text(self, kind):
        n = self.num(41, kind, 0, 0); hm = _hm; cx = self.cx
        if n < 1 or (kind and n > 64) or n > 2 * self.n - self.ntxt: _bad()
        self.ntxt += n; b1 = b2 = b3 = 0; out = bytearray()
        if kind:                                 # the template has paid for one character
            self.room -= n - 1
            if self.room < 0: _bad()
        for i in range(n):
            node = 1; ii = min(i, 255)
            for k in range(8):
                cx[0] = hm(90 + kind, node); cx[1] = hm(cx[0], b1); cx[2] = hm(cx[1], b2); cx[3] = hm(cx[2], b3)
                cx[4] = hm(hm(cx[0], ii), 0x300)
                node = node * 2 + self.bit(5, 3620 + (k == 0))
            b3 = b2; b2 = b1; b1 = node & 255; out.append(b1)
        return bytes(out)

    # ---- lines
    def lines(self):
        hm = _hm; cx = self.cx; s1 = {}; s2 = {}; a = b = c = h = 0; self.room = self.n; tpl = self.tpl
        for _ in range(self.nrec):
            k1 = hm(a, b) >> 16; k2 = hm(hm(a, b), c) >> 16; g2 = s2.get(k2, 0); g1 = s1.get(k1, 0)
            cx[0] = hm(60, h & 255); cx[1] = hm(61, hm(a, g2)); cx[2] = hm(62, k2); cx[3] = hm(63, hm(k2, h & 15))
            hit = self.bit(4, 3560); h = h * 2 + hit; t = g2
            if not hit and g1 != g2:
                cx[0] = hm(64, g1); cx[1] = hm(65, hm(a, g1)); cx[2] = hm(66, k1)
                hit = self.bit(3, 3561); t = g1
            if not hit:
                t = self.num(40, min(a, 63), 0, 0)
                if not 0 <= t <= len(tpl): _bad()
                if t == len(tpl):
                    if t >= self.n // 3 + 65792: _bad()      # more than there can be different ones
                    T = _ObjTpl(self.text(0), self.syntax)
                    if (T.type == _ROWV and T.nn != 3 + self.g[3].nc) or (T.type == _ROWT and T.nn != self.g[1].nc): _bad()
                    tpl.append(T)
            if t >= len(tpl): _bad()
            T = tpl[t]; self.room -= len(T.s)
            if self.room < 0: _bad()
            self.rec.append(T)
            if T.type >= _ROWF: self.nf += T.nn
            elif T.type != _LIT: self.g[T.type - _ROWV].n += 1
            s1[k1] = s2[k2] = t; c = b; b = a; a = t
        if self.g[3].nc: self.g[3].n = self.g[0].n

    # ---- values
    def spare(self, g, salt, m, last, i, ms):
        hm = _hm; cx = self.cx; nd = 1; pm = abs(m).bit_length()
        for _ in range(5):
            h = hm(salt, nd); cx[0] = h; cx[1] = hm(h, pm); cx[2] = hm(h, last + 100); cx[3] = hm(cx[1], i); cx[4] = hm(cx[2], i)
            nd = nd * 2 + self.bit(5, ms + nd)
        if nd & 31 > g.f.dec: _bad()
        return nd & 31

    def value(self, gi, at, i, alt, p, kind):
        g = self.g[gi]; hm = _hm; cx = self.cx; gk = 2 if gi == 3 else gi; S = 2900 + gk * 100; salt = gi * 0x1357; a = alt[0]
        cx[0] = hm(30 + salt, i); cx[1] = hm(cx[0], g.eh[i]); k = self.bit(2, S); g.eh[i] = (g.eh[i] * 2 + k) & 15
        if k: g.s[at] = self.text(1); g.fl[at] = _EXC; g.eq[i] = g.eq[i] << 2 & _M32; return
        x = None
        for k in range(3):
            if alt[k] in alt[:k]: continue
            h = hm(hm(7 + salt, k), kind)
            cx[0] = hm(h, i); cx[1] = hm(h, g.eq[i] & 0xff); cx[2] = hm(cx[0], g.pc); cx[3] = hm(hm(h, g.eq[i] & 15), g.pc)
            if self.bit(4, S + 10 + k * 8 + i):
                x = alt[k]; g.pc = (g.pc * 4 + k + 1) & 255; g.eq[i] = (g.eq[i] << 2 | k + 1) & _M32; break
        else: g.pc = g.pc * 4 & 255; g.eq[i] = g.eq[i] << 2 & _M32
        sh = 32 - self.pbits; seen = self.seen; u = i + salt
        h1 = hm(hm(u, _h64(g.pv[0])), _h64(g.pv[1])) >> sh
        h2 = (hm(hm(hm(u, _h64(g.ps[0])), _h64(g.ps[1])), _h64(g.ps[2])) >> sh) + (1 << self.pbits)
        h3 = (hm(hm(u, _h64(a)), 7) >> sh) + (2 << self.pbits)
        if x is None:
            cv = (seen.get(h1, 0), a + seen.get(h2, 0), seen.get(h3, 0))
            for k in range(3):
                if cv[k] in cv[:k]: continue
                h = hm(17 + salt, k)
                cx[0] = hm(h, i); cx[1] = hm(h, g.kh & 0xff); cx[2] = hm(cx[0], g.kh & 0xfff); cx[3] = hm(hm(h, g.pc), g.kh & 15)
                if self.bit(4, S + 40 + k * 8 + i): x = cv[k]; g.kh = (g.kh << 2 | k + 1) & _M32; break
        limit = _OBJ_F32_LIM if g.f.kind == _F32 else _OBJ_LIM
        if x is None:
            v = 1; q = p; dd = 0; g.kh = g.kh << 2 & _M32
            if g.f.kind == _FREE:
                g.dh[i] = dd = self.spare(g, 41 + salt, p, g.dh[i], i, S + 65); v = 10 ** dd; q = _div_round(p, v)
            x = q + self.num(8 + gk * 9 + min(kind, 2) * 3 + min(i, 2), g.nbh[i], g.nbh[i - 1] if i else 64, min(dd, 3) * 2 + (kind == 1))
            g.nbh[i] = self.lastnb
            if abs(x) > limit // v: _bad()
            x *= v
        if abs(x) > limit: _bad()
        seen[h1] = x; seen[h2] = x - a; seen[h3] = x
        g.pv = [x, g.pv[0]]; g.ps = [x - a, g.ps[0], g.ps[1]]; fl = 0
        if not x: cx[0] = hm(11 + salt, i); cx[1] = hm(cx[0], g.pc); fl = _NEG0 if self.bit(2, S + 5) else 0
        g.s[at] = x; g.fl[at] = fl

    def row(self, gi, r, A, B, C, kind):
        g = self.g[gi]; nc = g.nc; g.pc = 0
        for i in range(nc):
            a = 0 if A is None else g.val(A * nc + i); b = a if B is None else g.val(B * nc + i); c = b if C is None else g.val(C * nc + i)
            p = a
            if kind == 0: p = (a + b) >> 1
            elif kind == 1: p = a + b - c - ((a + b - 2 * c) >> 3)
            elif kind == 3: p = a + b - c
            self.value(gi, r * nc + i, i, (a, b, c), a if abs(p) > _OBJ_LIM else p, kind)
        g.done[r] = 1

    # ---- faces
    def efind(self, a, b):
        for n, e in enumerate(reversed(self.eo[a])):         # newest first
            if n == _WALK: return None
            if e[1] == b: return e
        return None

    def rowno(self, gi, cands, frm, lim, ctx):
        cx = self.cx; hm = _hm; tried = []; ah = self.ah
        for v, ct in cands:
            if v >= lim or v in tried: continue
            nt = len(tried); h = hm(hm(50 + gi, ct), nt); a = ah[gi]
            cx[0] = h; cx[1] = hm(h, a & 0xf); cx[2] = hm(h, a & 0xfff); cx[3] = hm(h, ctx + 0x100); cx[4] = hm(hm(h, ctx), a & 0xff)
            if self.bit(5, 3300 + gi * 64 + ct * 8 + nt): ah[gi] = (a << 3 | ct) & _M32; return v
            tried.append(v)
        ah[gi] = (ah[gi] << 3 | 7) & _M32
        d = frm + self.num(5 + gi, self.lastnb, cands[0][1], 0)
        if not 0 <= d < lim: _bad()
        return d

    def face(self, T, f):
        hm = _hm; cx = self.cx; n = T.nc; k = T.k; g0 = self.g[0]; c2r = self.c2r; r2c = self.r2c
        ids = []; r = []; fresh = []; uvold = self.maxr[1]
        for j in range(n):
            cd = []; jj = min(j, 3); j2 = min(j, 2); nv = len(c2r)
            def cand(v, t):
                if v < nv and len(cd) < 16 and all(v != x[0] for x in cd): cd.append((v, t))
            if j >= 2:
                for i, e in enumerate(self.eo[ids[0]][:-5:-1]): cand(e[1], i if j == n - 1 else i + 4)
            if j:
                for i, e in enumerate(self.ei[ids[j - 1]][:-5:-1]): cand(e[0], 4 + i if j >= 2 else i)
            if self.np:
                for i in range(3): cand(self.p1[i], 8 + i)
                if j: cand(ids[j - 1] + 1, 11)
                cand(self.p1[j2] + 1, 12)
                if self.np > 1:
                    for i in range(3): cand(self.p2[i], 13 + i)
            cd = [x for x in cd if x[0] not in ids[:4]]
            h = hm(jj + (4 if n > 4 else n - 3) * 8, 1); hist = self.hist; pat = self.pat
            cx[0] = h; cx[1] = hm(h, hist & 0xfff); cx[2] = hm(h, hist & 0xffffff)
            c3 = hm(h, cd[0][1] if cd else 99); cx[4] = hm(c3, pat & 0xffff); cx[3] = hm(c3, hist & 63); cx[5] = hm(hm(h, len(cd)), pat)
            isnew = self.bit(6, 3500 + jj); fresh.append(isnew); self.hist = (hist << 1 | isnew) & _M32
            frm = r[j - 1] if j else c2r[self.p1[0]] if self.np else 0
            if isnew:
                A = r[j - 1] if j else c2r[self.p1[2]] if self.np else None
                B = r[0] if j >= 2 else c2r[self.p1[1]] if self.np else None; C = None; kind = 0 if j == 2 else 2
                self.pat = (pat << 4 | 14) & _M32
                raw = self.rowno(0, ((self.maxr[0], 0), (frm + 1, 1)), frm, g0.n, 20 + jj)
                if r2c[raw] is not None: _bad()
                if j == 2:
                    e = self.efind(ids[1], ids[0])
                    if e is not None: C = c2r[e[2]]; kind = 1
                if j == 3 and n == 4: C = r[1]; kind = 3
                if j > 3: B = r[j - 2]; C = r[j - 3]
                if C is None and self.np: C = c2r[nv - 1]
                self.row(0, raw, A, B, C, kind)
                got = nv; c2r.append(raw); r2c[raw] = got; self.eo.append([]); self.ei.append([])
            else:
                got = None
                for i, (v, t) in enumerate(cd):
                    h = hm(hm(jj, 2), t); pat = self.pat
                    cx[0] = h; cx[1] = c1 = hm(h, i); cx[2] = hm(h, pat & 0xff); cx[3] = hm(c1, pat & 0xfff)
                    cx[4] = hm(c1, pat); cx[5] = hm(c1, self.hist & 0x1ff)
                    if self.bit(6, 3510 + j2 * 16 + t): got = v; self.pat = (pat << 4 | t) & _M32; break
                if got is None:
                    self.pat = (self.pat << 4 | 15) & _M32
                    got = (ids[j - 1] if j else self.p1[0] if self.np else 0) + self.num(1 + jj, self.lastnb, self.pat & 0xff, 0)
                    if not 0 <= got < nv: _bad()
                raw = c2r[got]
                if not self.welded:
                    old = raw; raw = self.rowno(0, ((old, 2), (self.maxr[0], 3), (frm + 1, 4)), frm, g0.n, 24 + jj)
                    if r2c[raw] is None:
                        r2c[raw] = got; g0.done[raw] = 1
                        g0.s[raw * 3:raw * 3 + 3] = g0.s[old * 3:old * 3 + 3]; g0.fl[raw * 3:raw * 3 + 3] = g0.fl[old * 3:old * 3 + 3]
                    elif r2c[raw] != got: _bad()
                    c2r[got] = raw
            self.maxr[0] = max(self.maxr[0], raw + 1); ids.append(got); r.append(raw); f[j * k] = raw
        tw = [self.efind(ids[(j + 1) % n], ids[j]) for j in range(n)]
        at = [[None] * n, [None] * n]
        for m in range(2):
            off = T.nx if m else T.tx; g = self.g[m + 1]
            if not off: continue
            for j in range(n):
                p = tw[j - 1]; a = b = None; c = self.at[m][r[j]]; l = at[m][j - 1] if j else self.lastat[m]
                if tw[j] is not None: a = tw[j][3][m][0]
                if p is not None: b = p[3][m][1]
                ctx = (a is not None) | (b is not None) << 1 | (a == b) << 2 | (c is not None) << 3 | (c == a) << 4 | fresh[j] << 5 | (l == a or l == b) << 6
                if m and T.tx: ctx |= (at[0][j] >= uvold) << 7
                if l is None: l = 0
                cd = [(v, t) for t, v in enumerate((a, b, c)) if v is not None] + [(self.maxr[m + 1], 3), (l, 4), (r[j], 5), (l + 1, 6)]
                got = self.rowno(m + 1, cd, l, g.n, ctx)
                f[j * k + off] = at[m][j] = self.at[m][r[j]] = self.lastat[m] = got
                self.maxr[m + 1] = max(self.maxr[m + 1], got + 1)
            if m: continue
            u = at[0]; done = g.done
            for j in range(n):
                if done[u[j]]: continue
                A = B = C = None; kind = 2; pv = u[j - 1]; nx = u[(j + 1) % n]; pp = u[j - 2]
                if done[pv] and done[nx]:
                    A = pv; B = nx; kind = 0; e = tw[(j + 1) % n]
                    if n == 4 and done[pp]: C = pp; kind = 3
                    if n == 3 and e is not None and e[3][0][0] == nx and e[3][0][1] == pv and e[3][0][2] is not None: C = e[3][0][2]; kind = 1
                elif done[pv]:
                    A = pv
                    if n > 3 and done[pp]: B = pp
                else: A = nx if done[nx] else self.lastuv
                self.row(1, u[j], A, B, C, kind); self.lastuv = u[j]
        for j in range(n):
            e = tw[j]
            if e is not None and any(e is x for x in tw[:j]): tw[j] = e = None
            if e is not None:
                for L in (self.eo[e[0]], self.ei[e[1]]):
                    for i in range(len(L) - 1, -1, -1):
                        if L[i] is e: del L[i]; break
                self.nopen -= 1
        for j in range(n):
            if tw[j] is None and self.nopen < self.emax:
                a = (j + 1) % n; b = (j + 2) % n; e = (ids[j], ids[a], ids[b], [(x[a], x[j], x[b]) for x in at])
                self.eo[ids[j]].append(e); self.ei[ids[a]].append(e); self.nopen += 1
        self.p2 = self.p1; self.p1 = ids[-3:]; self.np = min(self.np + 1, 2)

    def poly(self, T, f):
        for j in range(T.nn):
            l = self.lastl; cd = ((l + 1, 6), (l, 5)) if j else ((l, 6), (l + 1, 5))
            self.lastl = f[j] = self.rowno(0, cd, l, self.g[0].n, 29 if j else 28)

    # ---- normals
    def sums(self, pos, sm, vsum, owner):
        for T, f in self.faces:
            if T.type != _ROWF: continue
            n = T.nc; k = T.k; o = pos[f[0] * 3:f[0] * 3 + 3]
            u = [[pos[f[j * k] * 3 + i] - o[i] for i in range(3)] for j in range(n)]; t = max(_top(x) for x in u)
            if not t: continue
            t -= 25 if n > 4 else 29; u = [[_scale(x, t) for x in v] for v in u]; N = [0, 0, 0]
            for j in range(1, n - 1): N = [x + y for x, y in zip(N, _cross(u[j], u[j + 1]))]
            nn = _unit(N)
            for j in range(n):
                w = _angle([x - y for x, y in zip(u[(j + 1) % n], u[j])], [x - y for x, y in zip(u[j - 1], u[j])])
                c = [x * w >> 30 for x in nn]; ow = self.r2c[f[j * k]]; v = vsum[ow]
                for i in range(3): v[i] += c[i]
                if T.nx:
                    q = f[j * k + T.nx]; owner[q] = ow; s = sm[q]
                    for i in range(3): s[i] += c[i]; s[3 + i] += nn[i]

    def normals(self):
        g = self.g[2]; p = self.g[0]; f = g.f; hm = _hm; cx = self.cx; ONE = _OBJ_ONE
        pos = [p.val(i) for i in range(p.n * 3)]
        if p.f.kind == _F32:
            e = 166 - (max(map(abs, pos), default=0) >> 23); pos = [_f32_to_fix(_unord(x), e) for x in pos]
        sm = [[0] * 6 for _ in range(g.n)]; vsum = [[0] * 3 for _ in self.c2r]; owner = [None] * g.n; fol = {}
        self.sums(pos, sm, vsum, owner); hh = 0; score = [0, 0, 0]; nb = [0, 0, 0]
        for r in range(g.n):
            at = r * 3; s = sm[r]; pr = [s[:3], s[3:], vsum[owner[r]] if owner[r] is not None else s[:3]]
            pr = [[max(-16 * ONE, min(16 * ONE, x)) for x in v] if self.rawn else _unit(v) for v in pr]
            best = score.index(min(score)); P = pr[best]; dq = _howfar(max(abs(x - y) for v in pr for x, y in zip(v, P)))
            k1 = k2 = 0; c = [None] * 3
            for x in P: k2 = hm(k2, _h64((x + (1 << 13)) >> 14))
            k2 = (k2 >> 16) + 65536; c[1] = fol.get(k2)
            if r:
                for k in range(3): k1 = hm(k1, _h64(g.val(at - 3 + k)))
                k1 >>= 16; c[0] = r - 1; c[2] = fol.get(k1)
            hit = 0
            for w in range(3):
                if c[w] is None or c[w] in c[:w]: continue
                q = c[w] * 3; h = hm(80, w); far = _howfar(max(abs(f.from_s(g.val(q + k)) - P[k]) for k in range(3)))
                cx[0] = h; cx[1] = hm(h, hh & 255); cx[2] = hm(h, far + 100); cx[3] = hm(hm(h, far), hh & 15)
                hit = self.bit(4, 3570 + w)
                if hit: g.s[at:at + 3] = g.s[q:q + 3]; g.fl[at:at + 3] = g.fl[q:q + 3]; break
            hh = (hh * 2 + hit) & _M32; ab = [abs(x) for x in P]; big = ab.index(max(ab)); o = ((big + 1) % 3, (big + 2) % 3, big)
            for k in range(3):
                if hit: break
                a = at + o[k]; v = P[o[k]]; u = 1; dd = ex = fl = 0
                if k == 2 and not self.rawn:
                    s = f.from_s(g.val(at + o[0])); t = f.from_s(g.val(at + o[1]))
                    if abs(s) <= ONE and abs(t) <= ONE and s * s + t * t < ONE * ONE:
                        s = _isqrt(ONE * ONE - s * s - t * t); v = -s if v < 0 else s
                cx[0] = hm(81, k); cx[1] = hm(cx[0], g.eh[o[k]]); w = self.bit(2, 3575); g.eh[o[k]] = (g.eh[o[k]] * 2 + w) & 15
                if w: g.s[a] = self.text(1); g.fl[a] = _EXC; continue
                q = f.to_s(v)
                if f.kind == _FREE: dd = self.spare(g, 82, q, dq, 0, 3580); u = 10 ** dd; q = _div_round(q, u)
                if f.kind == _F32: ex = max(0, min(20, 30 - abs(v).bit_length()))
                x = q + self.num(36 + k, nb[k], nb[k - 1] if k else nb[2] + 64, dq * 32 + ex); nb[k] = self.lastnb
                if abs(x) > (_OBJ_F32_LIM if f.kind == _F32 else _OBJ_LIM) // u: _bad()
                x *= u
                if not x: cx[0] = hm(83, k); cx[1] = hm(cx[0], P[o[k]] < 0); fl = _NEG0 if self.bit(2, 3612) else 0
                g.s[a] = x; g.fl[a] = fl
            if r: fol[k1] = r
            fol[k2] = r; vv = [f.from_s(g.val(at + k)) for k in range(3)]
            for w in range(3): score[w] += (min(2 * ONE, sum(abs(x - y) for x, y in zip(vv, pr[w]))) - score[w]) >> 3

    # ---- the whole payload
    def run(self):
        self.lines(); g = self.g
        for x in g: m = x.n * x.nc; x.s = [0] * m; x.fl = bytearray(m); x.done = bytearray(x.n)
        nv = g[0].n; self.c2r = []; self.r2c = [None] * nv; self.eo = []; self.ei = []; self.at = [[None] * nv, [None] * nv]
        self.nopen = 0; self.emax = self.n // 16 + 1024; self.p1 = self.p2 = [0] * 3; self.np = self.lastl = self.hist = self.pat = 0
        self.maxr = [0] * 3; self.ah = [0] * 3; self.lastat = [None] * 2; self.lastuv = None; self.faces = []
        for T in self.rec:
            if T.type < _ROWF: continue
            if not nv: _bad()
            f = [0] * T.nn; self.face(T, f) if T.type == _ROWF else self.poly(T, f); self.faces.append((T, f))
        for k in (0, 1, 3):
            for l in range(g[k].n):
                if not g[k].done[l]: self.row(k, l, l - 1 if l else None, l - 2 if l > 1 else None, None, 2)
        if g[2].n: self.normals()
        if self.ip != len(self.p): _bad()
        return self.render()

    def number(self, g, i):
        f = g.f; s = g.s[i]; neg0 = g.fl[i] & _NEG0
        if g.fl[i] & _EXC: return s
        if f.kind == _F32: t = _put_f32(_unord(s) | (0x80000000 if neg0 else 0), f.prt, f.pt0)
        elif f.kind == _FREE: t = _put_dec(s, f.dec, True, f.pt0, neg0)
        else: t = _put_dec(s, f.dec - f.pad, False, False, neg0) + ("." if f.pad and f.pad == f.dec else "") + "0" * f.pad
        if t is None: _bad()
        return t.encode()

    def render(self):
        out = bytearray(); at = [0] * 4; rows = [0] * 3; faces = iter(self.faces); base = 0; after = False
        for T in self.rec:
            if T.type == _LIT: out += T.s
            else:
                nums = []
                if self.syntax and T.type == _ROWV and after: base = rows[0]; after = False
                if T.type == _ROWF: after = True
                if T.type >= _ROWF:
                    for c, v in enumerate(next(faces)[1]):
                        if T.rel:
                            w = c % T.k; v -= rows[0 if not w else 1 if w == T.tx else 2]
                            if v >= 0: _bad()
                            nums.append(b"%d" % v)
                        elif self.syntax:
                            if v < base: _bad()
                            nums.append(b"%d" % (v - base))
                        else: nums.append(b"%d" % (v + 1))
                else:
                    for c in range(T.nn): k = 3 if T.type == _ROWV and c >= 3 else T.type - _ROWV; nums.append(self.number(self.g[k], at[k])); at[k] += 1
                    rows[T.type - _ROWV] += 1
                parts = T.s.split(b"\2" if T.rel else b"\1"); out += parts[0]
                for a, b in zip(nums, parts[1:]): out += a; out += b
            if len(out) > self.n: _bad()
        if len(out) != self.n: _bad()
        return bytes(out)

def obj_decode(payload, n: int) -> bytes:
    p = bytes(payload)
    if not 0 <= n <= OBJ_MAXRAW: raise ValueError("bad parameters")
    if len(p) < _OBJ_HEAD + 4: _bad()
    return _OBJ(p, n).run()

# ---- vulp-mesh (vulp_mesh.c)
_M64 = (1 << 64) - 1; _M61 = 1 << 61; _MESH_SIZE = (4, 8, 1, 1, 2, 2, 4, 4, 8); _MESH_SIGNED = (2, 4, 6, 8)
_M_SGN, _M_TOP, _M_LOW, _M_ROLE, _M_PICK, _M_FACE = 4096, 4160, 4164, 4228, 5728, 6088
_MGEN, _MPOS, _MNRM, _MUV, _MCOL, _MTAN, _MBIN, _MTRK, _MEDG, _MQUA = range(10)

def _clamp64(v): return ((v + (1 << 63)) & _M64) - (1 << 63)          # wrap to a signed 64-bit number

class _MeshArray:
    def __init__(self, z, rows):
        w, self.nc, self.n, self.off, self.step, self.per = z.words(6)
        self.role = w & 255; self.ty = w >> 8 & 15; self.end = "big" if w >> 12 & 1 else "little"
        role = self.role; self.ixd = w >> 13 & 1; self.fine = w >> 14 & 1
        if (w >> 15 or role > _MQUA or self.ty > 8 or not 1 <= self.nc <= 64 or not 1 <= self.n <= z.n or not self.per or (rows and self.n != rows)
                or (role in (_MNRM, _MBIN) and (self.nc != 3 or self.ty > 5)) or (role == _MPOS and (self.nc != 3 or self.ty > 1)) or (role == _MTAN and (self.nc not in (3, 4) or self.ty > 5))
                or (role in (_MTRK, _MQUA) and self.ty > 1) or (role == _MQUA and self.nc != 4) or (role == _MEDG and (self.nc != 1 or self.ty != 6 or self.ixd))): _bad()
        self.s = _MESH_SIZE[self.ty]; self.size = self.nc * self.s; self.mb = (23, 52)[self.ty] if self.ty < 2 else 0; self.f32 = 0
        if not self.step: self.step = self.size * self.per
        if self.off == _M32: self.off = z.next
        z.next = self.off + self.n * self.size
        runs = (self.n - 1) // self.per + 1
        if self.per > z.n // self.size or (runs - 1) * self.step > z.n: _bad()
        for i in range(runs): z.claim(self.off + i * self.step, (self.per if i + 1 < runs else self.n - i * self.per) * self.size)
        self.eq = [0] * 8; self.kh = self.rh = self.pc = 0; self.pv = [0, 0]; self.ps = [0, 0, 0]; self.score = [0] * 8; self.sg = 1; self.ts = [[0] * 5 for _ in range(8)]
        self.er = [None] * 8; self.le = [None] * 8; self.nz = [0] * 8; self.im = z.im
        self.fmask = (1 << max(4, min(16, self.n.bit_length()))) - 1; self.fol = {}

    def at(self, r): return self.off + r // self.per * self.step + r % self.per * self.size

    def load(self, p):
        v = int.from_bytes(self.im[p:p + self.s], self.end)
        if self.ty == 1 and self.f32:
            e = (v >> 52 & 2047) - 896; s = v >> 63 << 31
            v = s if not v << 1 & _M64 else s | (e << 23 & _M32) | v >> 29 & 0x7fffff
        if self.mb: m = (1 << (63 if self.mb == 52 else 31)) - 1; return -(v & m) if v > m else v
        return v - (1 << 8 * self.s) if self.ty in _MESH_SIGNED and v >> (8 * self.s - 1) else v

    def store(self, p, x, neg0):
        if self.mb:
            v = abs(x) | (x < 0 or neg0) << (63 if self.mb == 52 else 31)
            if self.f32: s = v >> 31 << 63; v = s | ((v >> 23 & 255) + 896) << 52 | (v & 0x7fffff) << 29 if v & 0x7f800000 else s
        else: v = x & ((1 << 8 * self.s) - 1)
        self.im[p:p + self.s] = v.to_bytes(self.s, self.end)

    def row(self, r): p = self.at(r); return [self.load(p + i * self.s) for i in range(self.nc)]
    def raw(self, r): p = self.at(r); return self.im[p:p + self.size]
    def expo(self, x): return max(1, abs(x) >> self.mb) if self.mb else 1

    def fix(self, x, E):
        if not self.mb: return x
        m = abs(x); e = m >> self.mb; f = m & ((1 << self.mb) - 1)
        if e: f |= 1 << self.mb
        else: e = 1
        sh = 59 - self.mb - (E - e); f = f << sh if sh >= 0 else 0 if sh < -62 else f >> -sh
        return -f if x < 0 else f

    def unfix(self, v, E):
        if not self.mb: return v
        m = abs(v); bl = m.bit_length(); sh = bl - self.mb - 1; e = E + bl - 60
        if not m: return 0
        if e < 1: sh += 1 - e; e = 1
        if sh > 62: return 0
        m = (m + (1 << (sh - 1))) >> sh if sh > 0 else m << -sh
        m = min(m + (e - 1 << self.mb), 0x7fefffffffffffff if self.mb == 52 else 0x7f7fffff)
        return -m if v < 0 else m

    def scale(self): return {2: 127, 3: 255, 4: 32767}.get(self.ty, 65535)
    def to30(self, x):
        E = (1023 if self.mb == 52 else 127) + 29
        if not self.mb: return _quot(0 if abs(x) > 65535 else x * _OBJ_ONE, self.scale())
        if self.expo(x) > E - 26: return -(1 << 34) if x < 0 else 1 << 34
        return self.fix(x, E)
    def from30(self, v): return self.unfix(v, (1023 if self.mb == 52 else 127) + 29) if self.mb else (v * self.scale() + (1 << 29)) >> 30

    def bias(self): return 1023 if self.mb == 52 else 127
    def to59(self, x): return self.to30(x) << 29 if not self.mb else 0 if self.expo(x) > self.bias() else self.fix(x, self.bias())
    def dir(self, r):
        o = [0, 0, 0] if r is None else [self.to30(x) for x in self.row(r)[:3]]
        return o if max(map(abs, o)) <= _OBJ_ONE * 3 // 2 else [0, 0, 0]

    def step_(self, p): return self.expo(p) + 60 - self.mb if self.mb else 1
    def off_by(self, x, p):
        if x == p: return self.step_(p) - 12
        if not self.mb: return abs(_clamp64(x - p)).bit_length()
        E = max(self.expo(x), self.expo(p)); return abs(self.fix(x, E) - self.fix(p, E)).bit_length() + E
    def level(self, l, p): return 0 if l is None else max(0, min(70, l - self.step_(p) + 12))

    def guess(self, x, y, w, kind):
        if kind == 2: return x
        E = max(map(self.expo, (x, y, w)))
        if not self.mb:
            if max(abs(x), abs(y), abs(w)) >> 60: return x
        else: x, y, w = (self.fix(k, E) for k in (x, y, w))
        return self.unfix((x + y) >> 1 if kind == 0 else x + y - w if kind == 3 else x + y - w - ((x + y - 2 * w) >> 3), E)

class _MESH(_OBJ):
    def __init__(self, p, layout, rest, n):
        global _CM_TABLES
        if _CM_TABLES is None: _CM_TABLES = _cm_tables()
        if len(p) < 4: _bad()
        self.p = p; self.n = n; self.lay = layout; self.lp = self.next = 0; self.im = bytearray(n); self.used = bytearray(n); self.rest = rest
        tb = max(14, min(22, (n // 24).bit_length() + 2)); self.sh = 32 - tb; self.pbits = tb - 2
        self.t = {}; self.seen = {}; self.w = {}; self.cx = [0] * 6; self.lastnb = 0
        self.st, self.dt = _CM_TABLES
        self.x1 = 0; self.x2 = _M32; self.x = int.from_bytes(p[:4], "big"); self.ip = 4

    def words(self, n):
        if len(self.lay) - self.lp < 4 * n: _bad()
        self.lp += 4 * n; return struct.unpack_from(f"<{n}I", self.lay, self.lp - 4 * n)

    def claim(self, p, n):
        if p + n > self.n or 1 in self.used[p:p + n]: _bad()
        self.used[p:p + n] = b"\1" * n

    def num(self, id, a, b, c):
        hm = _hm; cx = self.cx; node = 1
        for _ in range(6):
            k = hm(id, node); cx[0] = k; cx[1] = hm(k, a + 1); cx[2] = hm(k, b + 0x1000); cx[3] = hm(k, c + 0x2000)
            cx[4] = hm(hm(k, a), b); cx[5] = hm(cx[4], c)
            node = node * 2 + self.bit(6, id * 64 + node)
        self.lastnb = nb = node & 63
        if not nb: return 0
        k = hm(id, 0x5000); cx[0] = k; cx[1] = hm(k, nb); cx[2] = hm(k, a + 1); cx[3] = hm(k, c + 0x2000)
        neg = self.bit(4, _M_SGN + id); r = 1; h = hm(id, 0x6000 + nb)
        for i in range(nb - 2, -1, -1):
            t = nb - 2 - i; cx[0] = k = hm(h, i)
            if t < 4:
                cx[1] = hm(k, r & _M32); cx[2] = hm(cx[1], neg); cx[3] = hm(cx[1], a)
                r = r * 2 + self.bit(4, _M_TOP + t)
            else: r = r * 2 + self.bit(1, _M_LOW + i)
        return -r if neg else r

    # ---- values
    def value(self, a, pos, i, alt, p, kind):
        S = _M_ROLE + a.role * 150; hm = _hm; cx = self.cx; i2 = min(i, 3); ih = i & 7; x = None
        salt = a.role * 0x1357 + a.ty * 5 + a.f32 * 77
        for k in range(len(alt)):
            if alt[k] in alt[:k]: continue
            h = hm(hm(7 + salt, k), kind)
            cx[0] = hm(h, i); cx[1] = hm(h, a.eq[ih] & 0xff); cx[2] = hm(cx[0], a.pc); cx[3] = hm(hm(h, a.eq[ih] & 15), a.pc)
            if self.bit(4, S + 10 + k * 4 + i2): x = alt[k]; a.pc = (a.pc * 4 + k + 1) & 255; a.eq[ih] = (a.eq[ih] << 2 | (k & 1) + 1) & _M32; break
        else: a.pc = a.pc * 4 & 255; a.eq[ih] = a.eq[ih] << 2 & _M32
        sh = 32 - self.pbits; seen = self.seen; u = i + salt
        h1 = hm(hm(u, _h64(a.pv[0])), _h64(a.pv[1])) >> sh
        h2 = (hm(hm(hm(u, _h64(a.ps[0])), _h64(a.ps[1])), _h64(a.ps[2])) >> sh) + (1 << self.pbits)
        h3 = (hm(hm(u, _h64(alt[0])), 7) >> sh) + (2 << self.pbits)
        if x is None:
            cv = (seen.get(h1, 0), _clamp64(alt[0] + seen.get(h2, 0)), seen.get(h3, 0))
            for k in range(3):
                if cv[k] in cv[:k]: continue
                h = hm(17 + salt, k)
                cx[0] = hm(h, i); cx[1] = hm(h, a.kh & 0xff); cx[2] = hm(cx[0], a.kh & 0xfff); cx[3] = hm(hm(h, a.pc), a.kh & 15)
                if self.bit(4, S + 40 + k * 4 + i2): x = cv[k]; a.kh = (a.kh << 2 | k + 1) & _M32; break
        if x is None:
            a.kh = a.kh << 2 & _M32
            x = _clamp64(p + self.num(a.role * 4 + i2, a.level(None if a.er[ih] is None else a.er[ih] >> 4, p), a.level(a.le[i - 1 & 7], p) if i else 99,
                                      kind * 8 + i2 * 2 + (a.mb == 23)))
        bits = (64 if a.mb == 52 else 32) if a.mb else a.s * 8; lim = 1 << (bits - 1 if a.mb or a.ty in _MESH_SIGNED else bits)
        if not (1 - lim if a.mb else -lim if a.ty in _MESH_SIGNED else 0) <= x < lim: _bad()
        d = _clamp64(x - alt[0]); seen[h1] = x; seen[h2] = d; seen[h3] = x; a.pv = [x, a.pv[0]]; a.ps = [d, a.ps[0], a.ps[1]]; k = 0
        if a.mb and not x:
            cx[0] = hm(11 + salt, i); cx[1] = hm(cx[0], a.pc); cx[2] = hm(cx[0], a.nz[ih]); k = self.bit(3, S + 5); a.nz[ih] = (a.nz[ih] * 2 + k) & 63
        a.store(pos, x, k); a.le[ih] = l = a.off_by(x, p)
        a.er[ih] = l * 16 if a.er[ih] is None else a.er[ih] + ((l * 16 - a.er[ih]) * 5 >> 4)

    def row_hash(self, a, r):
        h = a.nc
        for x in a.row(r): h = _hm(h, _h64(x))
        return h >> 16 & a.fmask

    def row_hit(self, a, r, refs, kind, geo):
        S = _M_ROLE + a.role * 150 + 60; hm = _hm; cx = self.cx; done = []; salt = a.role * 0x777
        for f, t in refs:
            if f is None: continue
            b = a.raw(f)
            if b in done: continue
            far = 9 if geo is None else _howfar(max(abs(a.to30(x) - g) for x, g in zip(a.row(f), geo)))
            h = hm(hm(80 + salt, t), len(done)); cx[0] = h; cx[1] = hm(h, a.rh & 0xff); cx[2] = hm(h, far + 100)
            cx[3] = hm(hm(h, far), a.rh & 15); cx[4] = hm(hm(h, kind), a.rh & 0xfff)
            if self.bit(5, S + t * 8 + len(done)): p = a.at(r); self.im[p:p + a.size] = b; a.rh = (a.rh << 3 | t) & _M32; return True
            done.append(b)
        a.rh = (a.rh << 3 | 7) & _M32
        return False

    def row(self, a, r, f, kind, geo, whole, fine=None):
        a.pc = 0
        if whole:
            key = f[3] if f[3] is not None else f[0]; last = None
            if key is not None: h = self.row_hash(a, key); last = a.fol.get(h); a.fol[h] = r
            if self.row_hit(a, r, ((f[3], 0), (f[0], 1), (f[1], 2), (f[2], 3), (last, 4)), kind, geo): return
        elif a.role == 1 and f[0] is not None:
            h = self.row_hash(a, f[0]); last = a.fol.get(h); a.fol[h] = r
            if last is not None and self.row_hit(a, r, ((last, 5),), kind, None): return
        o = range(a.nc); p = a.at(r); R = [None if k is None else a.row(k) for k in f]
        if geo is not None: ab = [abs(x) for x in geo]; big = ab.index(max(ab)); o = ((big + 1) % 3, (big + 2) % 3, big, *range(3, a.nc))
        for k, i in enumerate(o):
            alt = [R[0][i] if R[0] else 0]
            if geo is not None and k < 3 and fine: g = a.unfix(fine[i], a.bias())
            elif geo is not None and k == 2 and a.fine and a.mb == 52:
                u, v = (a.to59(a.load(p + j * a.s)) for j in o[:2]); u = _isqrt(max(0, (1 << 118) - u * u - v * v)); g = a.unfix(-u if geo[i] < 0 else u, 1023)
            elif geo is not None and k < 3:
                g = geo[i]
                if k == 2:
                    u, v = (a.to30(a.load(p + j * a.s)) for j in o[:2])
                    if abs(u) <= _OBJ_ONE and abs(v) <= _OBJ_ONE and u * u + v * v < _OBJ_ONE * _OBJ_ONE: u = _isqrt(_OBJ_ONE * _OBJ_ONE - u * u - v * v); g = -u if g < 0 else u
                g = a.from30(g)
            else:
                b = R[1][i] if R[1] else alt[0]; c = R[2][i] if R[2] else b; g = a.guess(alt[0], b, c, kind); alt += [x[i] for x in R[1:] if x]
            self.value(a, p + i * a.s, i, alt, g, kind)

    def begin(self, a):
        if a.ty != 1: return
        self.cx[0] = 999; a.f32 = self.bit(1, _M_FACE + 60)
        if a.f32: a.mb = 23

    def table(self, a):
        self.begin(a)
        for r in range(a.n): self.row(a, r, (r - 1 if r else None, r - 2 if r > 1 else None, r - 3 if r > 2 else None, None), 2, None, a.nc > 1)

    def track(self, a):
        self.begin(a)
        for r in range(a.n):
            v = [a.row(r - 1 - k) if r > k else None for k in range(3)]; last = None; a.pc = 0; v[0] = v[0] or [0] * a.nc
            if r:
                h = _hm(self.row_hash(a, r - 1), self.row_hash(a, r - 2) if r > 1 else 0) >> 16 & a.fmask; last = a.fol.get(h); a.fol[h] = r
                if a.nc > 1 and self.row_hit(a, r, ((r - 1, 1), (last, 4), (r - 2 if r > 1 else None, 2)), 2, None): continue
            v[1] = v[1] or v[0]; v[2] = v[2] or v[1]; p = a.at(r); o = list(range(a.nc)); unit = 1 << 60; quat = a.role == _MQUA; cols = list(zip(*v))
            if quat and r: big = [abs(a.to30(x)) for x in v[0]]; o.append(o.pop(3 - big[::-1].index(max(big))))
            for i in o:
                abc = cols[i]; ts = a.ts[i & 7]; E = max(map(a.expo, abc)); x, y, w = (a.fix(k, E) for k in abc)
                g = (abc[0], a.unfix(x + (x - y >> 1), E), a.unfix(2 * x - y, E), a.unfix(3 * x - 3 * y + w, E))
                if quat and i == o[3] and unit > 0: w = _isqrt(unit); g = (*g, a.from30(-w if 2 * x - y < 0 else w))
                best = ts.index(min(ts[:len(g)])); alt = [abc[0]]
                if a.nc > 1: alt += [abc[1]] if r > 1 else []
                elif last is not None: alt.append(a.load(a.at(last)))
                self.value(a, p + i * a.s, i, alt, g[best], best); x = a.load(p + i * a.s)
                if quat: w = a.to30(x); unit = 0 if abs(w) > _OBJ_ONE else unit - w * w
                for k in range(len(g)): ts[k] += (a.off_by(x, g[k]) - a.step_(x) + 12) * 16 - ts[k] >> 2

    # ---- faces
    def pick(self, g, cands, frm, lim, ctx):
        cx = self.cx; hm = _hm; done = []
        for v, t in cands:
            if v is None or v >= lim or v in done: continue
            k = len(done); h = hm(hm(50 + g, t), k); ah = self.ah[g]
            cx[0] = h; cx[1] = hm(h, ah & 0xf); cx[2] = hm(h, ah & 0xfff); cx[3] = hm(h, ctx + 0x100); cx[4] = hm(hm(h, ctx), ah & 0xff)
            if self.bit(5, _M_PICK + g * 72 + t * 8 + k): self.ah[g] = (ah << 3 | t & 7) & _M32; return v
            done.append(v)
        self.ah[g] = (self.ah[g] << 3 | 7) & _M32
        d = frm + self.num((50 if g < 2 else 55) + g, self.lastnb, cands[0][1], 0)
        if not 0 <= d < lim: _bad()
        return d

    def face(self, P, c0, n):
        hm = _hm; cx = self.cx; f = self.ix; ids = []; c2r = self.c2r; r2c = self.r2c; nfaces = self.nfaces
        for j in range(n):
            pr = f[c0 + j - 1] if j else self.lastr if nfaces else 0; jj = min(j, 3); j2 = min(j, 2); nv = len(c2r); cd = []
            def cand(v, t, hint=None):
                if v < nv and len(cd) < 16 and all(v != x[0] for x in cd): cd.append((v, t, hint))
            if j >= 2:
                for i, e in enumerate(self.eo[ids[0]][:-5:-1]): cand(e[1], i if j == n - 1 else i + 4, e[5])
            if j:
                for i, e in enumerate(self.ei[ids[j - 1]][:-5:-1]): cand(e[0], 4 + i if j >= 2 else i, e[4])
            if nfaces:
                for i in range(3): cand(self.p1[i], 8 + i)
                if j: cand(ids[j - 1] + 1, 11)
                cand(self.p1[j2] + 1, 12)
                if nfaces > 1:
                    for i in range(3): cand(self.p2[i], 13 + i)
            cd = [x for x in cd if x[0] not in ids[:4]]
            hist = self.hist; pat = self.pat; h = hm(jj * 8 + min(n, 4) * 64, 1); cx[0] = h; cx[1] = hm(h, hist & 0xfff); cx[2] = hm(h, hist & 0xffffff)
            k = hm(h, cd[0][1] if cd else 99); cx[4] = hm(k, pat & 0xffff); cx[3] = hm(k, hist & 63); cx[5] = hm(hm(h, len(cd)), pat)
            fresh = self.bit(6, _M_FACE + jj); self.hist = (hist << 1 | fresh) & _M32
            R = [f[c0 + j - 1] if j else c2r[self.p1[2]] if nfaces else None, f[c0 + (0 if j == 2 and n == 3 else j - 2)] if j >= 2 else c2r[self.p1[1]] if nfaces else None, None, None]; kind = 2
            if j == 2:
                e = self.efind(ids[1], ids[0]); kind = 2 if n > 3 else 0
                if e is not None: R[2] = c2r[e[2]]; kind = 1
            elif j == 3 and n == 4: R[1] = f[c0]; R[2] = f[c0 + 1]; kind = 3
            if R[2] is None and nfaces: R[2] = c2r[-1]
            if fresh:
                self.pat = (pat << 4 | 14) & _M32
                v = self.pick(0, ((self.maxr, 0), (pr + 1, 1)), pr, self.nv, 20 + jj)
                if r2c[v] is not None: _bad()
                self.row(P, v, R, kind, None, False); got = nv; c2r.append(v); r2c[v] = got; self.eo.append([]); self.ei.append([]); self.refs[v] = (R, kind); self.order.append(v)
            else:
                got = hint = None
                for i, (v, t, hi) in enumerate(cd):
                    h = hm(hm(jj, 2), t); pat = self.pat; cx[0] = h; cx[1] = c1 = hm(h, i); cx[2] = hm(h, pat & 0xff); cx[3] = hm(c1, pat & 0xfff)
                    cx[4] = hm(c1, pat); cx[5] = hm(c1, self.hist & 0x1ff)
                    if self.bit(6, _M_FACE + 8 + j2 * 16 + t): got = v; hint = hi; self.pat = (pat << 4 | t) & _M32; break
                if got is None:
                    self.pat = (self.pat << 4 | 15) & _M32
                    got = (ids[j - 1] if j else self.p1[0] if nfaces else 0) + self.num(52 + jj, self.lastnb, self.pat & 0xff, 0)
                    if not 0 <= got < nv: _bad()
                t0 = c2r[got]; prev = self.prev; t1 = prev.get(t0); t2 = prev.get(t1); t3 = prev.get(t2)
                v = self.pick(1, ((hint, 2), (t0, 3), (self.maxr, 4), (t1, 5), (pr + 1, 6), (t2, 7), (t3, 8)), pr, self.nv,
                              jj * 2 + (hint == t0) + 8 * (t1 is not None) + 16 * (hint is not None))
                if r2c[v] is None:
                    r2c[v] = got; prev[v] = t0; c2r[got] = v; R[3] = t0; p = P.at(v); self.im[p:p + P.size] = P.raw(t0); self.refs[v] = (R, kind); self.order.append(v)
                elif r2c[v] != got: _bad()
            self.maxr = max(self.maxr, v + 1); ids.append(got); f.append(v)
        self.lastr = f[c0]
        for j in range(n):
            x = (j + 1) % n; e = self.efind(ids[x], ids[j])
            if e is not None:
                self.twin[c0 + j] = e[3]; self.nopen -= 1
                for L in (self.eo[e[0]], self.ei[e[1]]):
                    for i in range(len(L) - 1, -1, -1):
                        if L[i] is e: del L[i]; break
            elif self.nopen < self.emax:
                e = (ids[j], ids[x], ids[(j + 2) % n], c0 + j, f[c0 + j], f[c0 + x]); self.eo[ids[j]].append(e); self.ei[ids[x]].append(e); self.nopen += 1
        self.p2 = self.p1; self.p1 = ids[-3:]; self.nfaces += 1

    def nx(self, c): j, n = self.corner[c]; return c - j if j + 1 == n else c + 1

    # ---- normals and corners
    def sums(self, P):
        pos = [P.row(i) for i in range(self.nv)]; G = max(P.expo(x) for v in pos for x in v); c0 = 0
        sm = [[0] * 9 for _ in pos]; psum = [[0] * 9 for _ in self.c2r]; self.fn = []; self.ang = []
        for n in self.ar:
            f = self.ix[c0:c0 + n]; c0 += n; u = [pos[v] for v in f]; E = max(P.expo(x) for v in u for x in v); o = [P.fix(x, E) for x in u[0]]
            u = [[P.fix(x, E) - y for x, y in zip(v, o)] for v in u]; t = max(map(_top, u))
            if not t: self.fn.append([0, 0, 0]); self.ang += [0] * n; continue
            t -= 25 if n > 4 else 29; u = [[_scale(x, t) for x in v] for v in u]; N = [0, 0, 0]
            for j in range(1, n - 1): N = [x + y for x, y in zip(N, _cross(u[j], u[j + 1]))]
            nn = _unit(N); self.fn.append(nn); sh = 2 * (G + 39 - E - t); N = [0 if sh > 62 else x >> sh for x in N]
            for j, v in enumerate(f):
                w = _angle([x - y for x, y in zip(u[(j + 1) % n], u[j])], [x - y for x, y in zip(u[j - 1], u[j])])
                c = [x * w >> 30 for x in nn]; self.ang.append(w)
                for s in (sm[v], psum[self.r2c[v]]):
                    for k in range(3): s[k] += c[k]; s[3 + k] += nn[k]; s[6 + k] = max(-_M61, min(_M61, s[6 + k] + N[k]))
        return sm, psum

    def normals(self, a, sm, psum):
        for v in self.order:
            s = sm[v]; c = self.r2c[v]; pr = [_unit(x) for x in (s[:3], s[3:6], s[6:], psum[c][:3] if c is not None else s[:3])]; best = a.score.index(min(a.score[:4]))
            self.row(a, v, *self.refs[v], pr[best], True); self.rate(a, v, pr)

    def rate(self, a, r, pr):
        x = [a.to30(k) for k in a.row(r)[:3]]
        for w, p in enumerate(pr): a.score[w] += (min(2 * _OBJ_ONE, sum(abs(k - g) for k, g in zip(x, p))) - a.score[w]) >> 3

    # ---- tangents. An array that is done: (array, index array or None, has a row per corner)
    def src(self, s, c, v):
        if s is None or (s[2] and c is None): return None
        return v if not s[2] else s[1].load(s[1].at(c)) if s[1] else c

    def tangents(self, P, U):
        self.ft = []; self.vt = [[0, 0, 0] for _ in range(self.nv)]; c0 = 0
        for n in self.ar:
            f = self.ix[c0:c0 + n]; u = [P.row(v) for v in f[:3]]; E = max(P.expo(x) for v in u for x in v); u = [[P.fix(x, E) for x in v] for v in u]
            u = [[x - y for x, y in zip(v, u[0])] for v in u[1:]]; t = max(map(_top, u)) - 29; u = [[_scale(x, t) for x in v] for v in u]; w = []
            uv = [U[0].row(self.src(U, c0 + i, f[i])) for i in range(3)]
            for k in (0, 1):
                E = max(U[0].expo(x[k]) for x in uv); x = [U[0].fix(y[k], E) for y in uv]; x = [x[1] - x[0], x[2] - x[0]]; e = _top(x) - 29; w.append([_scale(y, e) for y in x])
            e = -1 if w[0][0] * w[1][1] < w[0][1] * w[1][0] else 1; o = _unit([e * (x * w[1][1] - y * w[1][0]) for x, y in zip(*u)])
            self.ft.append(o); c0 += n
            for v in f:
                for k in range(3): self.vt[v][k] += o[k] >> 4

    def side(self, a, r, R, kind, c, f, v):
        N, T, _ = self.S; rn = self.src(N, c, v); rt = self.src(T, c, v)
        if a.role == _MBIN and rn is not None and rt is not None:
            x = [N[0].to59(k) for k in N[0].row(rn)]; y = [T[0].to59(k) for k in T[0].row(rt)[:3]]
            fine = [a.sg * (k + (1 << 58) >> 59) for k in _cross(x, y)]; t = [k >> 29 for k in fine]; t = [0 if abs(k) >> 31 else k for k in t]
            self.row(a, r, R, kind, t, True, fine if a.mb else None)
        else:
            n = N[0].dir(rn) if N else [0, 0, 0]; zero = [0, 0, 0]
            def flat(t, sg=1):
                d = (t[0] * n[0] >> 2) + (t[1] * n[1] >> 2) + (t[2] * n[2] >> 2) >> 28; return [sg * x for x in _unit([x - (0 if abs(d) >> 31 else y * d >> 30) for x, y in zip(t, n)])]
            pr = [flat(_unit(self.vt[v]) if self.ft else zero, a.sg), flat(self.ft[f] if self.ft and f is not None else zero, a.sg),
                  flat(a.dir(R[3] if R[3] is not None else R[1])), flat(a.dir(R[0]))]
            best = a.score.index(min(a.score[:4])); self.row(a, r, R, kind, pr[best], True); self.rate(a, r, pr); t = pr[f is not None]
        if sum(x * y >> 2 for x, y in zip(t, a.dir(r))) < 0: a.sg = -a.sg

    # ---- arrays with a row per corner
    def pv(self, c): j, n = self.corner[c]; return c - 1 if j else c + n - 1

    def fan(self, c, lim):
        fn = self.fn; cf = self.cf; s = list(fn[cf[c]]); q = [x * self.ang[c] >> 30 for x in s]; twin = self.twin
        for way in (0, 1):
            u = c
            for _ in range(64):
                m = twin.get(u if way else self.pv(u))
                if m is None: break
                if way: m = self.nx(m)
                if m == c: break
                if sum(x * y >> 30 for x, y in zip(fn[cf[u]], fn[cf[m]])) < lim: break
                for k, x in enumerate(fn[cf[m]]): s[k] += x; q[k] += x * self.ang[m] >> 30
                u = m
            if m == c: break
        return [_unit(s), _unit(q)]

    def corners(self, a, I, psum):
        self.begin(a); last = {}; last2 = {}; twin = self.twin; X = []; done = set(); top = f = 0; role = a.role; row = (lambda c: X[c]) if I else (lambda c: c)
        for c, v in enumerate(self.ix):
            j, n = self.corner[c]; c0 = c - j; t = twin.get(c); q = twin.get(self.pv(c)); kind = 2; r = c; fresh = True; old = last.get(v)
            t1 = row(self.nx(t)) if t is not None and self.nx(t) < c else None; t2 = row(q) if q is not None and q < c else None
            R = [row(c - 1) if c else None, row(c - 2) if c > 1 else None, None, t1 if t1 is not None else t2 if t2 is not None else old]
            if I:
                b = R[0]; ctx = (t1 is not None) + 2 * (t2 is not None) + 4 * (t1 == t2) + 8 * (old is not None) + 16 * (old == t1) + 32 * (b == t1 or b == t2) + 64 * (j == 0)
                r = self.pick({_MUV: 2, _MNRM: 3}.get(role, 4), ((t1, 0), (t2, 1), (old, 2), (top, 3), (b, 4), (None if b is None else b + 1, 5), (last2.get(v), 6)), b or 0, a.n, ctx)
                if r >> 8 * I.s: _bad()
                p = I.at(c); self.im[p:p + I.s] = r.to_bytes(I.s, I.end); X.append(r); fresh = r not in done; done.add(r); top = max(top, r + 1); R[3] = old
            if fresh:
                if j > 1 and j == n - 1:
                    R[1] = row(c0); kind = 0; t = twin.get(c0)
                    if n == 4: R[2] = row(c0 + 1); kind = 3
                    elif n == 3 and t is not None and self.corner[t][1] == 3:
                        y = self.nx(t); w = self.nx(y)
                        if y < c0 and w < c0 and t < c0 and a.raw(row(t)) == a.raw(row(c0 + 1)) and a.raw(row(y)) == a.raw(row(c0)): R[2] = row(w); kind = 1
                if I: R = [None if k == r else k for k in R]
                elif role in (_MNRM, _MTAN, _MBIN): R[2] = t1 if t1 is not None else R[2]; R[1] = t2 if t2 is not None else R[1]; R[3] = old
                if role == _MNRM:
                    s = psum[self.r2c[v]]; pr = [self.fn[f], *(_unit(s[k:k + 3]) for k in (0, 3, 6)), *self.fan(c, 929887697), *self.fan(c, _OBJ_ONE // 2)]
                    self.row(a, r, R, kind, pr[a.score.index(min(a.score))], True); self.rate(a, r, pr)
                elif role in (_MTAN, _MBIN): self.side(a, r, R, kind, c, f, v)
                else: self.row(a, r, R, kind, None, True)
            if old != r: last2[v] = old; last[v] = r
            f += j == n - 1
        if I:
            R = (None,) * 4
            if role in (_MNRM, _MTAN, _MBIN): a.role = 0
            for i in range(a.n):
                if i not in done: self.row(a, i, R, 2, None, a.nc > 1); R = (i, None, None, None)
            a.role = role

    def edges(self, a):
        c = h = 0; cx = self.cx; nc = len(self.ix)
        for r in range(a.n):
            while c < nc and self.twin.get(c, nc) < c: c += 1
            cx[0] = _hm(90, h & 255); cx[1] = _hm(91, h & 3); k = self.bit(2, _M_FACE + 62); h = h << 1 | k
            v = c if k else c + self.num(60, self.lastnb, 0, 0)
            if not -1 << 31 <= v < 1 << 31: _bad()
            a.store(a.at(r), v, 0)
            if 0 <= v < nc: c = v + 1

    def keep(self, a, i, corner):
        k = {_MNRM: 0, _MTAN: 1}.get(a.role, 2 if a.role == _MUV and self.S[2] is None and a.nc > 1 and a.ty < 8 else None)
        if k is not None: self.S[k] = (a, i, corner)

    def mesh(self):
        nva, nca, ns = self.words(3)
        if not nva or nva > 256 or nca > 256 or ns > self.n // 3: _bad()
        A = []; self.nv = 0
        for i in range(nva):
            A.append(_MeshArray(self, self.nv)); self.nv = A[0].n
            if A[0].role != 1 or A[i].ixd or A[i].role > _MBIN: _bad()
        segs = []; nf = 0
        for _ in range(ns):
            w, arity, k, off, gap = self.words(5); ty = w & 15; cnt = w >> 8 & 7; inv = w >> 5 & 1
            if (w & ~0x73f or not 2 <= ty <= 7 or cnt == 3 or cnt > 4 or (inv and (ty != 6 or cnt)) or (not arity and not cnt and not inv) or 0 < arity < 3 or arity > 255 or not k
                    or k > self.n // 3 - nf or self.n < off != _M32 or gap > self.n): _bad()
            nf += k; segs.append((_MESH_SIZE[ty], "big" if w >> 4 & 1 else "little", cnt, arity, k, off, gap, inv))
        self.begin(A[0]); self.ar = []; self.corner = []; place = []; a = b = 3; cx = self.cx
        for s, end, cnt, arity, k, p, gap, inv in segs:
            if p == _M32: p = self.next
            for _ in range(k):
                v = arity
                if not v:
                    cx[0] = _hm(60, a); cx[1] = _hm(cx[0], b); v = a if self.bit(2, _M_FACE + 61) else a + self.num(56, min(a, 9), 0, 0); b = a; a = v
                    if not 3 <= v <= 255: _bad()
                self.claim(p, cnt + v * s)
                if cnt: self.im[p:p + cnt] = v.to_bytes(cnt, end)
                self.ar.append(v); place.append((p + cnt, s, end, inv)); self.corner += [(j, v) for j in range(v)]; p += cnt + v * s + gap
            self.next = p
        C = []
        for _ in range(nca):
            if not self.corner: _bad()
            a = _MeshArray(self, 0); I = None; nc = len(self.corner)
            if a.role in (_MPOS, _MTRK, _MQUA) or (not a.ixd and a.role != _MEDG and a.n != nc): _bad()
            if a.ixd:
                I = _MeshArray(self, nc)
                if I.ixd or I.role or I.nc != 1 or not 2 <= I.ty <= 7: _bad()
            C.append((a, I))
        self.ix = []; self.twin = {}; self.c2r = []; self.r2c = [None] * self.nv; self.prev = {}; self.eo = []; self.ei = []; self.refs = {}; self.order = []
        self.nopen = self.nfaces = self.lastr = self.hist = self.pat = self.maxr = 0; self.ah = [0] * 5; self.emax = self.n // 16 + 1024; self.p1 = self.p2 = [0] * 3; c = 0
        for n, (p, s, end, inv) in zip(self.ar, place):
            self.face(A[0], c, n)
            for j in range(n):
                v = self.ix[c + j]
                if v >> 8 * s: _bad()
                self.im[p + j * s:p + j * s + s] = (v ^ _M32 if inv and j == n - 1 else v).to_bytes(s, end)
            c += n
        R = (None,) * 4
        for i in range(self.nv):
            if i not in self.refs: self.row(A[0], i, R, 2, None, False); self.refs[i] = (R, 2); self.order.append(i); R = (i, R[0], R[1], None)
        sm = psum = None; self.S = [None] * 3; self.ft = None
        def need(a):
            if a.role == _MTAN and self.S[2] and not self.ft and nf: self.tangents(A[0], self.S[2])
        for a in A[1:]:
            self.begin(a); need(a)
            if a.role in (_MTAN, _MBIN):
                for v in self.order: self.side(a, v, *self.refs[v], None, None, v)
            elif a.role == 2 and nf:
                if sm is None: sm = self.sums(A[0])
                self.normals(a, *sm)
            else:
                for v in self.order: self.row(a, v, *self.refs[v], None, a.nc > 1)
            self.keep(a, None, False)
        for a, I in C:
            if a.role == _MNRM and psum is None:
                psum = self.sums(A[0])[1]; self.cf = [k for k, n in enumerate(self.ar) for _ in range(n)]; self.twin.update({y: x for x, y in self.twin.items() if y < x})
            need(a)
            if a.role == _MEDG: self.edges(a)
            else: self.corners(a, I, psum); self.keep(a, I, True)

    def run(self):
        while self.lp < len(self.lay):
            k, = self.words(1)
            if k > 1: _bad()
            if k: self.mesh(); continue
            a = _MeshArray(self, 0)
            if a.ixd: _bad()
            if a.role in (_MTRK, _MQUA): self.track(a); continue
            if a.role == _MNRM or a.role > _MCOL: a.role = 0
            self.table(a)
        if self.ip != len(self.p): _bad()
        free = [i for i, u in enumerate(self.used) if not u]
        if len(free) != len(self.rest): _bad()
        for i, x in zip(free, self.rest): self.im[i] = x
        return bytes(self.im)

def mesh_decode(payload, layout, rest, n: int) -> bytes:
    """Decode a vulp-mesh stream. A transcription of vulp_mesh.c; very slow."""
    return _MESH(bytes(payload), bytes(layout), bytes(rest), n).run()

# ---------------------------------------------------------------- deflate again (for vulp-3mf)
# What vulp/vulp_zip.c does, which follows zlib and miniz decision by decision. Python's own zlib module will not do: other
# builds of it (zlib-ng, for one) write other bytes. Slow (about 200 KB/s).

_LBASE = (3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258)
_LEXT = (0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0)
_DBASE = (1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577)
_DEXT = (0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13)
_CLORDER = (16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15)
_CLEXT = (0,) * 16 + (2, 3, 7)
_FIXL = (8,) * 144 + (9,) * 112 + (7,) * 24 + (8,) * 8; _FIXD = (5,) * 32
_ZCONF = (None, (4,4,8,4), (4,5,16,8), (4,6,32,32), (4,4,16,16), (8,16,32,32), (8,16,128,128), (8,32,128,256), (32,128,258,1024), (32,258,258,4096))
_MZPROBES = (0, 1, 6, 32, 16, 32, 128, 256, 512, 768, 1500)
_ZDIST = 32768 - 262

def _ranges(base, ext, first, size):         # value - first -> the code whose range it is in
    t = [0] * size
    for k, b in enumerate(base):
        for v in range(b, min(b + (1 << ext[k]), first + size)): t[v - first] = k
    return t
_LSYM = _ranges(_LBASE, _LEXT, 3, 256); _DSYM = _ranges(_DBASE, _DEXT, 1, 32768)

def _codes(lens):
    nxt = {}; k = 0; out = []
    for b in range(1, 17): nxt[b] = k = (k + (lens.count(b - 1) if b > 1 else 0)) << 1
    for b in lens:
        if not b: out.append(0); continue
        out.append(int(format(nxt[b], "0%db" % b)[::-1], 2)); nxt[b] += 1
    return out

class _Deflate:
    def __init__(self, data, method):
        self.d = data; self.n = len(data); self.out = bytearray(); self.bits = self.nb = 0
        self.kind = method >> 4; self.level = method & 15; self.new()

    def new(self): self.lf = [0] * 288; self.lf[256] = 1; self.df = [0] * 32; self.sym = []

    def put(self, v, k):
        self.bits |= v << self.nb; self.nb += k
        while self.nb >= 8: self.out.append(self.bits & 255); self.bits >>= 8; self.nb -= 8

    def align(self):
        if self.nb: self.put(0, 8 - self.nb)

    def add(self, ln, v):                    # ln 0: the literal v, else a match v bytes back
        self.sym.append((ln, v))
        if ln: self.lf[257 + _LSYM[ln - 3]] += 1; self.df[_DSYM[v - 1]] += 1
        else: self.lf[v] += 1

    def symbols(self, ll, dl):
        lc = _codes(ll); dc = _codes(dl); put = self.put
        for ln, v in self.sym:
            if not ln: put(lc[v], ll[v]); continue
            c = _LSYM[ln - 3]; put(lc[257 + c], ll[257 + c]); put(ln - _LBASE[c], _LEXT[c])
            c = _DSYM[v - 1]; put(dc[c], dl[c]); put(v - _DBASE[c], _DEXT[c])
        put(lc[256], ll[256])

    def stored(self, a, n): self.align(); self.put(n & 65535, 16); self.put(~n & 65535, 16); self.out += self.d[a:a + n]

    def runs(self, runs, order, cl):         # (code, extra) pairs that describe the code lengths
        cc = _codes(cl)
        for c in order: self.put(cl[c], 3)
        for c, x in runs: self.put(cc[c], cl[c]); self.put(x, _CLEXT[c])

    # ---- zlib
    def zlengths(self, freq, elems, most, extra, base, fix):
        """(code lengths, last symbol used, bits with them, bits with the fixed codes)"""
        f = list(freq[:elems]) + [0] * (elems + 1); dep = [0] * (2 * elems + 1); dad = [0] * (2 * elems + 1); ln = [0] * (2 * elems + 1)
        heap = [0] + [i for i in range(elems) if f[i]]; last = heap[-1] if len(heap) > 1 else -1; opt = stat = 0
        while len(heap) < 3:
            if last < 2: last += 1; i = last
            else: i = 0
            heap.append(i); f[i] = 1; opt -= 1
            if fix: stat -= fix[i]
        n = len(heap) - 1; less = lambda a, b: f[a] < f[b] or (f[a] == f[b] and dep[a] <= dep[b])
        def down(k):
            v = heap[k]; j = k * 2
            while j <= n:
                if j < n and less(heap[j + 1], heap[j]): j += 1
                if less(v, heap[j]): break
                heap[k] = heap[j]; k = j; j *= 2
            heap[k] = v
        for i in range(n // 2, 0, -1): down(i)
        node = elems; done = []
        while True:
            a = heap[1]; heap[1] = heap[n]; n -= 1; down(1); b = heap[1]; done += [a, b]
            f[node] = f[a] + f[b]; dep[node] = max(dep[a], dep[b]) + 1; dad[a] = dad[b] = node; heap[1] = node; node += 1; down(1)
            if n < 2: break
        done.reverse(); cnt = [0] * 17; over = 0            # done: from the root's children down
        for s in done:
            b = ln[dad[s]] + 1
            if b > most: b = most; over += 1
            ln[s] = b
            if s > last: continue
            cnt[b] += 1; x = extra[s - base] if s >= base else 0; opt += f[s] * (b + x)
            if fix: stat += f[s] * (fix[s] + x)
        if over:
            while over > 0:
                i = most - 1
                while not cnt[i]: i -= 1
                cnt[i] -= 1; cnt[i + 1] += 2; cnt[most] -= 1; over -= 2
            left = [s for s in done if s <= last]
            for i in range(most, 0, -1):
                for _ in range(cnt[i]): s = left.pop(); opt += (i - ln[s]) * f[s]; ln[s] = i
        return ln[:elems], last, opt, stat

    def zruns(self, lens):
        out = []; prev = -1; nxt = lens[0]; count = 0; most, least = (7, 4) if nxt else (138, 3)
        for i in range(len(lens)):
            cur = nxt; nxt = lens[i + 1] if i + 1 < len(lens) else -1; count += 1
            if count < most and cur == nxt: continue
            if count < least: out += [(cur, 0)] * count
            elif cur:
                if cur != prev: out.append((cur, 0)); count -= 1
                out.append((16, count - 3))
            else: out.append((17, count - 3) if count <= 10 else (18, count - 11))
            count = 0; prev = cur; most, least = (138, 3) if not nxt else (6, 3) if cur == nxt else (7, 4)
        return out

    def zblock(self, a, b, final):
        ll, l, o1, s1 = self.zlengths(self.lf, 286, 15, _LEXT, 257, _FIXL); dl, s, o2, s2 = self.zlengths(self.df, 30, 15, _DEXT, 0, _FIXD)
        runs = self.zruns(ll[:l + 1]) + self.zruns(dl[:s + 1]); cf = [0] * 19
        for c, _ in runs: cf[c] += 1
        cl, _, o3, _ = self.zlengths(cf, 19, 7, _CLEXT, 0, None); c = 18
        while c >= 3 and not cl[_CLORDER[c]]: c -= 1
        opt = (o1 + o2 + o3 + 3 * (c + 1) + 24) >> 3; stat = (s1 + s2 + 10) >> 3; best = min(opt, stat)
        if b - a + 4 <= best: self.put(final, 3); self.stored(a, b - a)
        elif stat == best: self.put(2 + final, 3); self.symbols(_FIXL, _FIXD)
        else:
            self.put(4 + final, 3); self.put(l - 256, 5); self.put(s, 5); self.put(c - 3, 4)
            self.runs(runs, _CLORDER[:c + 1], cl); self.symbols(ll, dl)
        if final: self.align()
        self.new()

    def zinsert(self, s):
        k = self.d[s:s + 3]
        k = ((k[0] << 12) ^ (k[1] << 6) ^ k[2]) & 65535 if self.kind else ((k[0] << 10) ^ (k[1] << 5) ^ k[2]) & 32767
        m = self.head.get(k, 0); self.prev[s & 32767] = m; self.head[k] = s
        return m

    def zmatch(self, s, m, best, at):
        d = self.d; good, _, nice, chain = _ZCONF[self.level]; left = self.n - s; limit = max(s - _ZDIST, 0); most = min(left, 258); nice = min(nice, left)
        if best >= good: chain >>= 2
        if best >= most: return most, at
        while True:
            if d[m + best] == d[s + best] and d[m + best - 1] == d[s + best - 1] and d[m:m + best] == d[s:s + best]:
                k = best + 1
                while k < most and d[m + k] == d[s + k]: k += 1
                at = m; best = k
                if k >= nice: break
            m = self.prev[m & 32767]; chain -= 1
            if m <= limit or not chain: break
        return best, at

    def zlib(self):
        d = self.d; n = self.n; s = a = at = 0; ln = 2; wait = False; full = (32768 if self.kind else 16384) - 1; lazy = _ZCONF[self.level][1]
        self.head = {}; self.prev = [0] * 32768
        while s < n:
            m = self.zinsert(s) if n - s >= 3 else 0
            if self.level <= 3:
                ln = 2
                if m and s - m <= _ZDIST: ln, at = self.zmatch(s, m, 2, at)
                if ln >= 3:
                    self.add(ln, s - at)
                    if ln <= lazy and n - s - ln >= 3:
                        for i in range(1, ln): self.zinsert(s + i)
                    s += ln
                else: self.add(0, d[s]); s += 1
            else:
                pl = ln; pa = at; ln = 2
                if m and pl < lazy and s - m <= _ZDIST:
                    ln, at = self.zmatch(s, m, pl, at)
                    if ln == 3 and s - at > 4096: ln = 2
                if pl >= 3 and ln <= pl:
                    self.add(pl, s - 1 - pa)
                    for i in range(1, pl - 1):
                        if s + i + 3 <= n: self.zinsert(s + i)
                    s += pl - 1; wait = False; ln = 2
                else:
                    if wait:
                        self.add(0, d[s - 1])
                        if len(self.sym) == full: self.zblock(a, s, 0); a = s
                    wait = True; s += 1; continue
            if len(self.sym) == full: self.zblock(a, s, 0); a = s
        if wait: self.add(0, d[s - 1])
        self.zblock(a, s, 1); return bytes(self.out)

    # ---- miniz
    def mlengths(self, f, most):
        order = sorted((c, i) for i, c in enumerate(f) if c); n = len(order); ln = [0] * len(f); cnt = [0] * 600
        if n == 1: cnt[1] = 1
        elif n:
            a = [c for c, _ in order]; a[0] += a[1]; root = 0; leaf = 2; M = 65535; a[0] &= M     # in place, as miniz does it
            for x in range(1, n - 1):
                if leaf >= n or a[root] < a[leaf]: v = a[root]; a[root] = x; root += 1
                else: v = a[leaf]; leaf += 1
                a[x] = v
                if leaf >= n or (root < x and a[root] < a[leaf]): v = a[root]; a[root] = x; root += 1
                else: v = a[leaf]; leaf += 1
                a[x] = (a[x] + v) & M
            a[n - 2] = 0
            for x in range(n - 3, -1, -1): a[x] = a[a[x]] + 1
            avail = 1; depth = 0; root = n - 2; x = n - 1
            while avail > 0:
                used = 0
                while root >= 0 and a[root] == depth: used += 1; root -= 1
                while avail > used: a[x] = depth; x -= 1; avail -= 1
                avail = 2 * used; depth += 1
            for v in a: cnt[v] += 1
            cnt[most] += sum(cnt[most + 1:]); total = sum(cnt[i] << (most - i) for i in range(1, most + 1))
            while total > 1 << most:
                cnt[most] -= 1; total -= 1
                for i in range(most - 1, 0, -1):
                    if cnt[i]: cnt[i] -= 1; cnt[i + 1] += 2; break
        for i in range(1, most + 1):
            for _ in range(cnt[i]): ln[order.pop()[1]] = i
        return ln

    def mblock(self, a, total, now, dict_, final):
        self.put(final, 1)
        if total < 48: ll, dl = _FIXL, _FIXD; head = 2
        else:
            ll = self.mlengths(self.lf, 15); dl = self.mlengths(self.df, 15); l = 286; s = 30
            while l > 257 and not ll[l - 1]: l -= 1
            while s > 1 and not dl[s - 1]: s -= 1
            runs = []; prev = 255; z = rep = 0
            for c in ll[:l] + dl[:s] + [-1]:
                if rep and (c != prev or rep == 6): runs += [(prev, 0)] * rep if rep < 3 else [(16, rep - 3)]; rep = 0
                if z and (c or z == 138): runs += [(0, 0)] * z if z < 3 else [(17, z - 3)] if z <= 10 else [(18, z - 11)]; z = 0
                if not c: z += 1
                elif c == prev: rep += 1
                elif c > 0: runs.append((c, 0))
                prev = c
            cf = [0] * 19
            for c, _ in runs: cf[c] += 1
            cl = self.mlengths(cf, 7); c = 19
            while c > 4 and not cl[_CLORDER[c - 1]]: c -= 1
            head = 16 + 3 * c + sum(cl[k] + _CLEXT[k] for k, _ in runs)
        body = ll[256] + sum(x * y for x, y in zip(self.lf[:256], ll)) + sum(self.lf[257 + i] * (ll[257 + i] + _LEXT[i]) for i in range(29)) \
            + sum(self.df[i] * (dl[i] + _DEXT[i]) for i in range(30))
        if total and now - a <= dict_ and ((self.nb + head + body) >> 3) + 1 >= total: self.put(0, 2); self.stored(a, total)
        else:
            if total < 48: self.put(1, 2)
            else: self.put(2, 2); self.put(l - 257, 5); self.put(s - 1, 5); self.put(c - 4, 4); self.runs(runs, _CLORDER[:c], cl)
            self.symbols(ll, dl)
        if final: self.align()
        self.new()

    def miniz(self):
        d = self.d; n = self.n; s = a = fill = dic = sl = sat = slit = total = 0; nc = 1; nf = 8; head = [0] * 32768; prev = [0] * 32768
        P = _MZPROBES[self.level]; P = (1 + (P + 2) // 3, 1 + ((P >> 2) + 2) // 3)
        def rec(ln, v):
            nonlocal nc, nf, total
            self.add(ln, v); total += ln or 1; nc += 3 if ln else 1; nf -= 1
            if not nf: nf = 8; nc += 1
        while s < n:
            while fill < n and fill - s < 258:
                if fill >= 2:
                    i = fill - 2; h = ((d[i] << 10) ^ (d[i + 1] << 5) ^ d[fill]) & 32767; prev[i & 32767] = head[h]; head[h] = i & 65535
                fill += 1
            look = fill - s; dic = min(dic, 32768 - look); ln = sl or 2; at = 0; move = 1; c = i = s & 32767; probes = P[ln >= 32]
            while look > ln:
                found = back = 0
                while not found:
                    probes -= 1
                    if not probes: break
                    for _ in range(3):
                        q = prev[i]; back = (s - q) & 65535
                        if not q or back > dic: found = 2; break
                        i = q & 32767
                        if d[s - back + ln] == d[s + ln] and d[s - back + ln - 1] == d[s + ln - 1]: found = 1; break
                if found != 1 or not back: break
                m = s - back; k = 0
                if d[m:m + ln] == d[s:s + ln]:
                    k = ln
                    while k < look and d[s + k] == d[m + k]: k += 1
                if k > ln: at = back; ln = k
            if (ln == 3 and at >= 8192) or c == at: at = ln = 0
            if sl:
                if ln > sl:
                    rec(0, slit)
                    if ln >= 128: rec(ln, at); sl = 0; move = ln
                    else: slit = d[s]; sat = at; sl = ln
                else: rec(sl, sat); move = sl - 1; sl = 0
            elif not at: rec(0, d[s])
            elif self.level <= 3 or ln >= 128: rec(ln, at); move = ln
            else: slit = d[s]; sat = at; sl = ln
            s += move; dic = min(dic + move, 32768)
            if nc > 65528 or (total > 31744 and (nc * 115) >> 7 >= total): self.mblock(a, total, s, dic, 0); a += total; total = 0; nc = 1; nf = 8
        self.mblock(a, total, s, dic, 1); return bytes(self.out)

def deflate(data, method: int, size: int) -> bytes:
    kind = method >> 4; level = method & 15
    if not 0 <= kind <= 2 or not (2 if kind == 2 else 1) <= level <= (10 if kind == 2 else 9) or len(data) > 1 << 28 or size < 0: raise ValueError("bad parameters")
    z = _Deflate(bytes(data), method); out = z.miniz() if kind == 2 else z.zlib()
    if len(out) != size: _bad()
    return out

# ---------------------------------------------------------------- recovery data (vulp_rs.c)

def gf_mul(a: int, b: int) -> int:
    """Product in GF(2^8) with polynomial 0x11d."""
    r = 0
    while b:
        if b & 1: r ^= a
        a <<= 1; b >>= 1
        if a & 0x100: a ^= 0x11D
    return r

_GF_ROWS = {}                                # c -> the products of c with 0..255, for bytes.translate

def rs_apply(matrix, rows: int, data, size: int) -> bytes:
    """matrix (rows x cols bytes) times cols blocks of size bytes over GF(2^8)."""
    cols = len(matrix) // rows if rows else 0
    if not (1 <= rows <= 255 and 1 <= cols <= 255 and size >= 1 and len(matrix) == rows * cols and len(data) == cols * size):
        raise ValueError("bad parameters")
    blocks = [bytes(data[c * size:(c + 1) * size]) for c in range(cols)]; out = bytearray()
    for r in range(rows):
        acc = 0
        for c in range(cols):
            k = matrix[r * cols + c]
            if k not in _GF_ROWS: _GF_ROWS[k] = bytes(gf_mul(k, x) for x in range(256))
            acc ^= int.from_bytes(blocks[c].translate(_GF_ROWS[k]), "little")
        out += acc.to_bytes(size, "little")
    return bytes(out)
