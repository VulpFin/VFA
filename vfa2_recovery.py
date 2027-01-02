# Copyright (C) 2025 TG11  -  AGPL-3.0-or-later (see LICENSE)
#!/usr/bin/env python3
"""
vfa2_recovery - recovery data for VFA2 archives (VFA2.md, "Recovery data").

    [recovery packets][archive]

The packets stand in front of the archive, where every VFA2 reader expects a self-extractor's program and skips it. So
the archive itself is the same, byte for byte, with and without them. They hold Reed-Solomon parity over GF(2^8): the
archive is cut into blocks, the blocks are dealt out to groups, and each group gets parity blocks. As many lost blocks of
a group can be computed again as parity blocks of that group are left. Each packet holds one parity block, the CRC32 of
every block of its group, so that it is known which ones are lost, and a copy of the archive's footer.

    add(f, percent)          put recovery data in front of the archive in an open file
    before(buf, end, footer) the recovery data that ends at `end`, if there is any (readers; one packet is checked)
    Survey(f)                look for packets in a file that may be damaged, and check every block
    repair(path, out, name)  write a repaired copy
"""
import array, collections, os, shutil, struct, zlib
from concurrent.futures import ThreadPoolExecutor

import vfa_extract as vx
from vfa_extract import VFAError

MAGIC, TAIL_MAGIC = b"VFR1", b"/VFR1"
HEAD = struct.Struct("<4sBBBBIQ66sH")        # magic, data blocks (K) and parity blocks (M) per group, log2 of the block size,
                                             # percent asked for, groups (G), packet number, the archive's footer, reserved
TAIL = struct.Struct("<II5s")                # CRC32 of everything before, packet size, end magic
MINLOG, MAXLOG = 9, 15                       # blocks of 512 bytes to 32 KiB
MAX_PACKET = HEAD.size + 4 * 254 + (1 << MAXLOG) + TAIL.size
MIN_PARITY = 2                               # so that damage across the border of two blocks can be repaired in any archive
BUDGET = 128 << 20                           # memory for the groups that are computed together
SLACK = 1 << 20                              # bytes inserted among the packets that the search for them allows for
MAX_MANIFEST = 1 << 24
LOST, UNKNOWN = 255, 254                     # Survey.where: block is damaged; no packet of its group is left to tell

def _footer(b):
    """(archive length, digest) of a VFA2 footer, or None."""
    import vfa2
    if len(b) != vfa2.FOOTER_SIZE or b[-5:] != vfa2.END_MAGIC: return None
    if struct.unpack_from("<I", b, vfa2.FOOT.size)[0] != zlib.crc32(b[:vfa2.FOOT.size]): return None
    _, _, length, kind, digest = vfa2.FOOT.unpack_from(b)
    return (length, digest) if kind == vfa2.DIGEST_SHA256 and length > vfa2.FOOTER_SIZE else None

class Layout:
    """The numbers that describe one set of packets; parse() accepts only those that fit together."""
    def __init__(self, k, m, log, percent, groups, footer):
        self.k, self.m, self.log, self.percent, self.groups, self.footer = k, m, log, percent, groups, footer
        self.block = 1 << log; self.length, self.digest = _footer(footer)
        self.blocks = (self.length + self.block - 1) >> log
        self.packets = m * groups; self.packet = HEAD.size + 4 * k + self.block + TAIL.size; self.size = self.packets * self.packet

    @classmethod
    def plan(cls, footer, percent):
        """Groups as large as GF(2^8) allows. Small blocks lose less to scattered damage, but each packet carries about 100
        bytes and 4 per block of its group besides the parity: that may be a quarter. Above 16 groups, save on it."""
        length, _ = _footer(footer); most = 25500 // (100 + percent); log = MINLOG
        while log < MAXLOG and (length > 16 * most << log or 4 * (HEAD.size + TAIL.size + 4 * min(most, (length >> log) + 1)) > 1 << log): log += 1
        blocks = (length + (1 << log) - 1) >> log; groups = (blocks + most - 1) // most; k = (blocks + groups - 1) // groups
        return cls(k, max(MIN_PARITY, (k * percent + 99) // 100), log, percent, groups, footer)

    @classmethod
    def parse(cls, head):
        """(layout, packet number) from the start of a packet, or None."""
        if len(head) < HEAD.size: return None
        magic, k, m, log, percent, groups, number, footer, reserved = HEAD.unpack_from(head)
        if magic != MAGIC or reserved or not k or not m or k + m > 255 or not MINLOG <= log <= MAXLOG or not groups: return None
        if _footer(footer) is None: return None
        lay = cls(k, m, log, percent, groups, footer)
        if groups > lay.blocks or (lay.blocks + groups - 1) // groups != k or number >= lay.packets: return None
        return lay, number

    def same(self, other): return HEAD.pack(MAGIC, self.k, self.m, self.log, self.percent, self.groups, 0, self.footer, 0) \
        == HEAD.pack(MAGIC, other.k, other.m, other.log, other.percent, other.groups, 0, other.footer, 0)

    def make(self, number, crcs, parity):
        body = HEAD.pack(MAGIC, self.k, self.m, self.log, self.percent, self.groups, number, self.footer, 0) + crcs + parity
        return body + TAIL.pack(zlib.crc32(body), self.packet, TAIL_MAGIC)

    def whole(self, packet):
        """Is this packet, whose head was parsed already, undamaged?"""
        return len(packet) == self.packet and packet[-TAIL.size:] == TAIL.pack(zlib.crc32(packet[:-TAIL.size]), self.packet, TAIL_MAGIC)

    def block_size(self, i): return min(self.block, self.length - (i << self.log))

    @property
    def reach(self):
        """The longest damage in one place that can always be repaired, wherever it is."""
        return (self.packets - 1) << self.log

    def __str__(self):
        return f"{self.percent}% ({size_text(self.size)}), repairs up to {size_text(self.reach)} of damage in one place"

def size_text(n):
    if n < 1 << 10: return f"{n} B"
    for i, unit in enumerate(("KiB", "MiB", "GiB", "TiB")):
        if n < 1 << (10 * i + 20) or unit == "TiB": return f"{n / (1 << (10 * i + 10)):.1f} {unit}"

# ---------------------------------------------------------------- arithmetic

def _native():
    import vfa2; return vfa2._native

def _tables():
    exp = [1] * 255
    for i in range(1, 255): exp[i] = (exp[i - 1] << 1) ^ (0x11D if exp[i - 1] & 0x80 else 0)
    log = {v: i for i, v in enumerate(exp)}
    return bytes([0] + [exp[-log[a] % 255] for a in range(1, 256)])

INVERSE = _tables()

def _coefficients(rows, k):
    """Rows of the parity matrix, 1 / ((255 - row) xor column): a Cauchy matrix, of which every square part is invertible."""
    return bytes(INVERSE[(255 - r) ^ c] for r in rows for c in range(k))

def _invert(a, n):
    """Inverse of an n x n matrix (bytes, row by row) over GF(2^8)."""
    apply = _native().rs_apply; rows = [bytearray(a[i * n:(i + 1) * n]) + bytes(int(j == i) for j in range(n)) for i in range(n)]
    for i in range(n):
        p = next(r for r in range(i, n) if rows[r][i]); rows[i], rows[p] = rows[p], rows[i]
        rows[i] = apply(bytes((INVERSE[rows[i][i]],)), 1, rows[i], 2 * n)
        for r in range(n):
            if r != i and rows[r][i]: rows[r] = apply(bytes((1, rows[r][i])), 1, bytes(rows[r]) + bytes(rows[i]), 2 * n)
    return b"".join(bytes(r[n:]) for r in rows)

def _decoder(k, lost, rows):
    """The matrix that computes the blocks `lost` of a group from its k blocks, each lost one replaced by a parity block,
    those of `rows` in turn."""
    n = len(lost); c = _coefficients(rows, k); inv = _invert(bytes(c[i * k + j] for i in range(n) for j in lost), n)
    t = bytearray(_native().rs_apply(inv, n, c, k))
    for i in range(n):
        for j, col in enumerate(lost): t[i * k + col] = inv[i * n + j]
    return bytes(t)

# ---------------------------------------------------------------- writing

def _shift(f, size, by):
    """Move the first `size` bytes of the file up by `by`, from the end backwards."""
    while size:
        n = min(size, 1 << 23); size -= n
        f.seek(size); b = f.read(n)
        if len(b) != n: raise VFAError("The archive could not be read back while adding recovery data.")
        f.seek(size + by); f.write(b)

def _write_packets(f, at, arc, lay):
    """Compute all packets for the archive at `arc` in the file, and write them at `at`."""
    k, b = lay.k, lay.block; matrix = _coefficients(range(lay.m), k); apply = _native().rs_apply
    batch = max(1, BUDGET // (k * b + lay.m * lay.packet))
    with ThreadPoolExecutor(min(8, os.cpu_count() or 1)) as pool:
        for g0 in range(0, lay.groups, batch):
            ng = min(batch, lay.groups - g0); data = [bytearray(k * b) for _ in range(ng)]
            for c in range(k):                            # block c of each of these groups: neighbours in the archive
                pos = (c * lay.groups + g0) * b; want = max(0, min(ng * b, lay.length - pos))
                f.seek(arc + pos); run = f.read(want)
                if len(run) != want: raise VFAError("The archive could not be read back while adding recovery data.")
                for g in range((want + b - 1) // b): data[g][c * b:(c + 1) * b] = run[g * b:(g + 1) * b].ljust(b, b"\0")
            crcs = [struct.pack(f"<{k}I", *(zlib.crc32(memoryview(d)[c * b:(c + 1) * b]) for c in range(k))) for d in data]
            parity = list(pool.map(lambda d: apply(matrix, lay.m, d, b), data)); del data
            for r in range(lay.m):
                n = r * lay.groups + g0; f.seek(at + n * lay.packet)
                f.write(b"".join(lay.make(n + g, crcs[g], parity[g][r * b:(r + 1) * b]) for g in range(ng)))

def add(f, percent: int) -> Layout:
    """Put recovery data in front of the archive that f (open for reading and writing) holds and nothing else."""
    if not 1 <= percent <= 100: raise ValueError("percent must be 1..100")
    import vfa2
    size = f.seek(0, os.SEEK_END); f.seek(max(0, size - vfa2.FOOTER_SIZE)); footer = f.read(vfa2.FOOTER_SIZE); foot = _footer(footer)
    if foot is None or foot[0] != size: raise VFAError("Recovery data can only be added to a plain VFA2 archive.")
    lay = Layout.plan(footer, percent); _shift(f, size, lay.size); _write_packets(f, 0, lay.size, lay); f.flush()
    return lay

# ---------------------------------------------------------------- reading

def before(buf, end, footer):
    """Layout of the recovery data that ends at `end` and belongs to the archive with this footer, or None. Looks at the
    last packet only."""
    if end < HEAD.size + TAIL.size: return None
    _, size, magic = TAIL.unpack(buf[end - TAIL.size:end])
    if magic != TAIL_MAGIC or not HEAD.size < size <= min(end, MAX_PACKET): return None
    packet = buf[end - size:end]; got = Layout.parse(packet)
    if got is None: return None
    lay, number = got
    return lay if lay.footer == footer and lay.whole(packet) and number == lay.packets - 1 and lay.size <= end else None

def _packets(f, size):
    """(offset, layout, number, packet) of every undamaged packet of the first set in the file. An archive may hold other
    archives, with packets of their own, but its own come first."""
    pos = base = 0; window = b""; lay = None
    while pos + len(MAGIC) <= size:
        i = window.find(MAGIC, pos - base)
        if i < 0:
            pos = max(pos, base + len(window) - len(MAGIC) + 1); f.seek(pos); window = f.read(1 << 20); base = pos
            if len(window) < len(MAGIC): return
            if MAGIC not in window: pos += len(window) - len(MAGIC) + 1
            continue
        pos = base + i; f.seek(pos); head = f.read(HEAD.size); got = Layout.parse(head)
        if got is not None and (lay is None or lay.same(got[0])):
            f.seek(pos); packet = f.read(got[0].packet)
            if got[0].whole(packet):
                if lay is None: lay = got[0]; size = min(size, pos - got[1] * lay.packet + 2 * lay.size + SLACK)
                yield pos, lay, got[1], packet
                pos += lay.packet; continue
        pos += 1

def present(path, limit: int = 1 << 26) -> bool:
    """Is there a packet near the start of the file?"""
    try:
        with open(path, "rb") as f: return next(_packets(f, min(limit, os.fstat(f.fileno()).st_size)), None) is not None
    except OSError: return False

class Survey:
    """What is left of an archive with recovery data: lay (None if no packet was found), packets {number: offset}, and
    where[i] for each block: LOST, UNKNOWN, or which of `starts`, the places where the archive may begin, it was found
    from. There are several when bytes are missing or were inserted in the middle."""
    def __init__(self, f, blocks: bool = True, footer=None):
        self.f = f; self.file_size = f.seek(0, os.SEEK_END); self.lay = None; self.packets = {}; self.first = self.last = 0
        for pos, lay, number, packet in _packets(f, self.file_size):
            if footer is not None and lay.footer != footer: return
            if self.lay is None:
                if lay.length > self.file_size + lay.block: return        # more is missing than any parity can replace
                self.lay = lay; self.first = pos - number * lay.packet; self.crcs = array.array("I", bytes(4 * lay.k)) * lay.groups
                self.known = bytearray(lay.groups)
            self.last = pos - number * lay.packet; self.packets.setdefault(number, pos); g = number % lay.groups
            if not self.known[g]:
                self.known[g] = 1; self.crcs[g * lay.k:(g + 1) * lay.k] = array.array("I", struct.unpack_from(f"<{lay.k}I", packet, HEAD.size))
        if self.lay is not None and blocks: self._check_blocks()

    def _starts(self):
        """Places where the archive may begin: after the packets, after an installer's manifest, and counted back from the
        end of the file (before a signature, and before pack_sfi's 88 bytes)."""
        end = self.last + self.lay.size; out = [end]
        if self.last > 0:
            self.f.seek(end); b = self.f.read(MAX_MANIFEST); i = b.find(vx.MANIFEST_MAGIC); hits = []
            while i >= 0:                                 # the text of a manifest may hold its end magic, too: the length decides
                if i >= 4 and struct.unpack_from("<I", b, i - 4)[0] == i - 4: hits = [i]; break
                if len(hits) < 8: hits.append(i)          # a damaged length: the blocks' CRC32s decide
                i = b.find(vx.MANIFEST_MAGIC, i + 1)
            out += [end + i + len(vx.MANIFEST_MAGIC) for i in hits]
        view = vx._FileView(self.f, 0, self.file_size); back = []; front = list(out)
        for e in (self.file_size, vx._authenticode_end(view, self.file_size)):
            c = e - vx.PYI_COOKIE_LEN; ends = (e, c) if view[max(0, c):max(0, c) + len(vx.PYI_MAGIC)] != vx.PYI_MAGIC else (c, e)
            back += [x - self.lay.length for x in ends]
        out = list(dict.fromkeys(out + back))
        # the best guess, for when no block is left that tells (up to 7 bytes of padding may precede a signature)
        self.guess = out.index(next((s for s in front[::-1] if any(abs(s - x) < 8 for x in back)), next((s for s in back if 0 <= s - end <= MAX_MANIFEST), front[-1])))
        return out

    def read_block(self, i, start):
        """Block i, if the archive begins at start; short if the file ends first."""
        pos = start + (i << self.lay.log)
        if pos < 0: return b""
        self.f.seek(pos); return self.f.read(self.lay.block_size(i))

    def crc(self, i): g = i % self.lay.groups; return self.crcs[g * self.lay.k + i // self.lay.groups]

    def good(self, i, b):
        return len(b) == self.lay.block_size(i) and zlib.crc32(b.ljust(self.lay.block, b"\0")) == self.crc(i)

    def _check_blocks(self):
        lay = self.lay; self.starts = self._starts(); self.where = bytearray(lay.blocks); self.lost = collections.defaultdict(list); now = 0
        for i in range(lay.blocks):
            if not self.known[i % lay.groups]: self.where[i] = UNKNOWN; continue
            for s in (now, *(x for x in range(len(self.starts)) if x != now)):
                if self.good(i, self.read_block(i, self.starts[s])): now = self.where[i] = s; break
            else: self.where[i] = LOST; self.lost[i % lay.groups].append(i // lay.groups)

    @property
    def damaged_packets(self): return self.lay.packets - len(self.packets)

    def beyond(self) -> int:
        """Blocks in groups that have lost more than their remaining parity can replace."""
        have = collections.Counter(n % self.lay.groups for n in self.packets)
        return sum(len(x) for g, x in self.lost.items() if len(x) > have[g])

    def rebuild(self, g):
        """Yield (block number, bytes) for the lost blocks of group g."""
        lay = self.lay; lost = self.lost[g]; b = lay.block
        rows = [n // lay.groups for n in range(g, lay.packets, lay.groups) if n in self.packets][:len(lost)]; data = bytearray(lay.k * b)
        for c in range(lay.k):
            i = c * lay.groups + g
            if i < lay.blocks and self.where[i] != LOST: part = self.read_block(i, self.starts[self.where[i]]); data[c * b:c * b + len(part)] = part
        for c, r in zip(lost, rows):
            self.f.seek(self.packets[r * lay.groups + g] + HEAD.size + 4 * lay.k); data[c * b:(c + 1) * b] = self.f.read(b)
        out = _native().rs_apply(_decoder(lay.k, lost, rows), len(lost), data, b)
        for j, c in enumerate(lost):
            i = c * lay.groups + g; part = out[j * b:j * b + lay.block_size(i)]
            if not self.good(i, part): raise VFAError("The recovery data contradicts itself; the archive cannot be repaired.")
            yield i, part

def _cookie(f, size, out, arc, length) -> bytes:
    """What pack_sfi puts after an archive in which PyInstaller's magic occurs: a copy of the cookie of the program, the first
    `size` bytes of f, with its length counted from there (see pack_sfi.pyi_trailer). b"" if there is no need for one."""
    m = vx.PYI_MAGIC; pos = arc; tail = b""; base = max(0, size - (1 << 24)); f.seek(base); program = f.read(size - base); i = program.rfind(m)
    if i < 0 or i + vx.PYI_COOKIE_LEN > len(program): return b""
    while pos < arc + length:
        out.seek(pos); b = out.read(min(1 << 20, arc + length - pos)); pos += len(b)
        if not b: return b""
        if m in tail + b:
            n = struct.unpack_from(">I", program, i + 8)[0] + arc + length - (base + i)
            return program[i:i + 8] + struct.pack(">I", n) + program[i + 12:i + vx.PYI_COOKIE_LEN] if n < 1 << 32 else b""
        tail = b[1 - len(m):]
    return b""

def _copy(f, pos, n, out):
    f.seek(pos)
    while n > 0:
        b = f.read(min(n, 1 << 22))
        if not b: return
        out.write(b); n -= len(b)

def _verified(path, arc=None, lay=None, report=None) -> bool:
    """Is the archive in this file undamaged (and is it the one that lay belongs to, beginning at arc)? Whether its recovery
    data is found from there is only reported: a damaged manifest stands in the way, and it is not covered."""
    import vfa2
    try:
        with vfa2.Archive2(path) as c:
            if lay is not None:
                if c.arc_start != arc or c.buf[c.footer_pos:c.footer_pos + vfa2.FOOTER_SIZE] != lay.footer: return False
                report["manifest"] = c.recovery is None
            return bool(c.verify_digest())
    except VFAError: return False

def repair(path, out, name) -> dict:
    """Write a repaired copy of the archive at path to out, a file open for reading and writing that is called name, and
    check it against the archive's SHA-256. Returns what was wrong; if that is nothing, out stays empty. Raises VFAError
    if it cannot be done.
    A self-extractor's program, the manifest and a signature are copied as they are: recovery data covers the archive."""
    with open(path, "rb") as f:
        s = Survey(f); lay = s.lay
        if lay is None:
            f.seek(0); anew = f" 'vfa rr {path}' makes new recovery data for it." if f.read(len(MAGIC)) in (MAGIC, b"VFA2") else ""
            raise VFAError("No usable recovery data was found in this file." + (" But the archive itself is undamaged." + anew if _verified(path) else ""))
        gone = s.beyond(); lost = sum(map(len, s.lost.values())); groups_gone = s.known.count(0)
        report = {"layout": lay, "blocks": lost, "packets": s.damaged_packets, "program": False, "manifest": False, "cookie": False}
        if gone:
            raise VFAError(f"Too much is damaged: {lost} of {lay.blocks} blocks of {lay.block} bytes are lost, and {gone} of them are in "
                           f"places with too little recovery data left ({len(s.packets)} of {lay.packets} packets are undamaged).")
        f.seek(0); head = f.read(len(MAGIC)); plain = s.first <= 0 or head == MAGIC; inside = "No usable recovery data was found in this file, only that of an archive inside it."
        if not plain and head in (b"VFA1", b"VFA2"): raise VFAError(inside)
        found = [w for w in s.where if w < UNKNOWN] or [s.guess]; begin, end = s.starts[found[0]], s.starts[found[-1]]
        # an installer may end in a copy of its program's cookie: make it anew if it is cut off or damaged beyond recognition.
        # If just its fields differ, there is no telling which of the two is right. (Nothing of this if there is a signature.)
        rest = max(0, s.file_size - end - lay.length); f.seek(end + lay.length); last = f.read(vx.PYI_COOKIE_LEN + 1)
        open_end = not plain and rest <= vx.PYI_COOKIE_LEN and vx._authenticode_end(vx._FileView(f, 0, s.file_size), s.file_size) == s.file_size
        cut = open_end and not (rest == vx.PYI_COOKIE_LEN and last[:len(vx.PYI_MAGIC)] == vx.PYI_MAGIC)
        report["program"] = not plain
        if not lost and not s.damaged_packets and not groups_gone and s.first == s.last and begin == end and len(set(found)) == 1 and not (cut and rest) \
                and (not plain or (begin == lay.size and begin + lay.length == s.file_size)):
            if not _verified(path, begin, lay, report): raise VFAError(inside)
            cookie = _cookie(f, s.first, f, begin, lay.length) if open_end else last
            if rest or not cookie or not open_end: report["cookie"] = cookie != last; return report
        need = lay.size + lay.length + (0 if plain else s.first); folder = os.path.dirname(os.path.abspath(name)); free = shutil.disk_usage(folder).free
        if free < need: raise VFAError(f"Not enough free space in {folder}: the repaired copy needs {size_text(need)}, {size_text(free)} are free.")
        if not plain: _copy(f, 0, s.first, out)
        at = out.tell(); out.seek(at + lay.size)
        if not plain:                                     # a manifest stands between the packets and the archive
            between = begin - (s.last + lay.size)
            if 0 < between <= MAX_MANIFEST: _copy(f, s.last + lay.size, between, out)
        arc = out.tell(); now = found[0]
        for i in range(lay.blocks):
            w = s.where[i]
            if w == LOST: continue
            if w != UNKNOWN: now = w
            out.seek(arc + (i << lay.log)); out.write(s.read_block(i, s.starts[now]))
        for g in list(s.lost):
            for i, part in s.rebuild(g): out.seek(arc + (i << lay.log)); out.write(part)
        out.seek(arc + lay.length); out.truncate()
        if cut: b = _cookie(f, s.first, out, arc, lay.length); out.seek(arc + lay.length); out.write(b)
        elif not plain:
            _copy(f, end + lay.length, s.file_size, out)
            if open_end: report["cookie"] = _cookie(f, s.first, out, arc, lay.length) != last
        _write_packets(out, at, arc, lay)
        out.flush()
    if not _verified(name, arc, lay, report):
        raise VFAError("The repaired archive does not match its SHA-256 digest" + (", because parts whose recovery data is gone "
                       "are damaged too." if groups_gone else ": this recovery data does not fit this archive."))
    return report
