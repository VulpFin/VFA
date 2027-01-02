# Copyright (C) 2025 TG11
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as
# published by the Free Software Foundation, either version 3 of the
# License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

#!/usr/bin/env python3
from __future__ import annotations
import argparse, getpass, io, os, shutil, sys, struct, time, pathlib, platform, json, re, stat, subprocess, ctypes
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import threading
from dataclasses import dataclass, field
from typing import List, Tuple, Optional, Dict
from datetime import datetime
# from vulp_codec import compress_block, decompress_block
global LOGGER

# ---------- Optional deps ----------
# cryptography and argon2 load on first use (see vfa_extract._crypto / _argon2): only encryption needs them, and
# importing argon2 costs ~0.17 s per run on Windows

import zlib, lzma, hashlib, bz2
try:
    import brotli; HAVE_BROTLI=True
except Exception:
    HAVE_BROTLI=False
try:
    import zstandard as zstd; HAVE_ZSTD=True
except Exception:
    HAVE_ZSTD=False
try:
    import blake3; HAVE_BLAKE3=True
except Exception:
    HAVE_BLAKE3=False
try:
    import xxhash; HAVE_XXH=True
except Exception:
    HAVE_XXH=False
try:
    import lz4.frame as lz4f; HAVE_LZ4=True
except Exception:
    HAVE_LZ4=False

import vfa_extract as vx   # the shared reader (also used by the SFX/SFI stubs and the viewer)
from vfa_extract import VFAError

WIN = (platform.system() == "Windows")
LIN = (sys.platform.startswith("linux"))

if WIN:
    try:
        import win32file, win32con, win32security, pywintypes
        HAVE_WIN32=True
    except Exception:
        HAVE_WIN32=False
else:
    HAVE_WIN32=False

# ---------- Logger ----------
LOG_COL_PIPE = 48

class VLog:
    LEVELS = {"quiet":0, "error":1, "warning":2, "info":3, "debug":4, "trace":5}
    def __init__(self, level:str="warning"):
        self.level = self.LEVELS.get(level, 2)
        self._lock = threading.Lock()
    def _fmt(self, level_name:str, msg:str):
        now = datetime.now().strftime("%m/%d/%Y %H:%M:%S.%f")[:-1]  # 5 decimals
        prefix = f"[VFA {level_name.upper():<7}] {now}"
        pad = LOG_COL_PIPE - len(prefix) - 1
        if pad < 1: pad = 1
        return f"{prefix}{' ' * pad}| {msg}"
    def _emit(self, lvl:int, name:str, msg:str):
        if self.level >= lvl:
            with self._lock:
                print(self._fmt(name, msg))
    def error(self, msg:str):   self._emit(1, "ERROR", msg)
    def warning(self, msg:str): self._emit(2, "WARNING", msg)
    def info(self, msg:str):    self._emit(3, "INFO", msg)
    def debug(self, msg:str):   self._emit(4, "DEBUG", msg)
    def trace(self, msg:str):   self._emit(5, "TRACE", msg)

LOGGER = VLog()

def human_bytes(n:int) -> str:
    units = ["B","KiB","MiB","GiB","TiB","PiB"]
    v = float(n); i = 0
    while v >= 1024 and i < len(units)-1:
        v /= 1024.0; i += 1
    return f"{v:.2f} {units[i]}"

def _parallel_workers(requested:int, unit_bytes:int, ram_mib:int=0, *, enabled:bool=True, extra_bytes:int=0) -> int:
    """Choose bounded worker count for independent compression units.

    Each in-flight unit keeps both raw input and compressed output alive. With no
    explicit limit, use a conservative 1 GiB scheduler budget; --max-ram-mib can
    raise or lower it. extra_bytes is per-worker codec memory (the vulp-cm model).
    """
    if not enabled: return 1
    cpu = os.cpu_count() or 1
    wanted = cpu if not requested else int(requested)
    if wanted <= 1: return 1
    wanted = min(wanted, 32)
    budget = max(64, int(ram_mib) if ram_mib else 1024) * (1 << 20)
    by_memory = max(1, budget // max(1, int(unit_bytes) * 2 + int(extra_bytes)))
    return max(1, min(wanted, by_memory))

def _parallel_pending(workers:int) -> int:
    """Keep a small ordered queue: enough work to occupy workers without hoarding input."""
    return max(1, workers)

class Progress:
    def __init__(self, total_files:int, total_bytes:int, *, live:Optional[bool]=None, stream=None, notify=None):
        self.notify = notify              # called with this object at each step (the creation window); may raise to stop
        self.total_files = total_files
        self.total_bytes = total_bytes
        self.done_files = 0
        self.done_bytes = 0
        self.start_ts = time.time()
        self.current_file = ""
        self.current_size = 0
        self.current_done = 0
        self.phase = "Compressing"
        self.stream = stream or sys.stderr
        self.live = bool(self.stream.isatty()) if live is None else bool(live and self.stream.isatty())
        self._last_render = 0.0
        self._rendered = False

    def begin_file(self, path:str, size:int):
        self.current_file = path
        self.current_size = max(0, int(size))
        self.current_done = 0
        self.phase = "Compressing"
        self.render(force=True)

    def update(self, amount:int):
        amount = max(0, int(amount))
        if not amount: return
        self.current_done += amount
        self.done_bytes += amount
        self.render()

    def finish_file(self):
        self.done_files += 1
        self.render(force=True)

    def set_phase(self, phase:str):
        self.phase = phase
        self.render(force=True)

    def render(self, *, force:bool=False):
        if self.notify is not None: self.notify(self)
        if not self.live: return
        now = time.time()
        if not force and now - self._last_render < 0.10: return
        self._last_render = now
        elapsed = max(0.0, now - self.start_ts)
        rate = self.done_bytes / elapsed if elapsed > 0 else 0.0
        remain = max(0, self.total_bytes - self.done_bytes)
        eta = remain / rate if rate > 0 else float("inf")
        ratio = (self.done_bytes / self.total_bytes) if self.total_bytes else 1.0
        pct = min(100.0, max(0.0, ratio * 100.0))
        eta_text = "--" if eta == float("inf") else f"{eta:.1f}s"
        name = self.current_file.replace("\\", "/")
        if len(name) > 42: name = "..." + name[-39:]
        msg = (f"\r{self.phase}: {pct:6.2f}% | files {self.done_files}/{self.total_files} | "
               f"bytes {human_bytes(self.done_bytes)}/{human_bytes(self.total_bytes)} | "
               f"{human_bytes(rate)}/s | ETA {eta_text}")
        if name: msg += f" | {name}"
        print(msg, end="", file=self.stream, flush=True)
        self._rendered = True

    def finish(self):
        if self.live and self._rendered:
            print(file=self.stream, flush=True)
            self._rendered = False

    def add_file(self, size:int, duration_s:float):
        self.update(size)
        self.finish_file()
    def estimate(self):
        elapsed = time.time() - self.start_ts
        rate = self.done_bytes / elapsed if elapsed > 0 else 0.0
        remain_bytes = max(0, self.total_bytes - self.done_bytes)
        eta = (remain_bytes / rate) if rate > 0 else float("inf")
        ratio = (self.done_bytes / self.total_bytes) if self.total_bytes > 0 else 0.0
        return elapsed, eta, rate, ratio

# ---------- Constants ----------
MAGIC = b"VFA1"
END_MAGIC = b"/VFA1"
VERSION = 1

AEAD_NONE = 0
AEAD_AESGCM = 1
KDF_NONE = 0
KDF_ARGON2ID = 1
KDF_SCRYPT = 2

M_NONE = 0
M_ZLIB = 1
M_LZMA = 2
M_BROTLI = 3
M_ZSTD = 4
M_XZ = 5
M_BZ2 = 6
M_LZ4 = 7
# M_VULP = #

# id -> canonical lowercase name
METHOD_NAMES = {
    M_NONE: "none",
    M_ZLIB: "zlib",
    M_LZMA: "lzma",
    M_BROTLI: "brotli",
    M_ZSTD: "zstd",
    M_XZ: "xz",
    M_BZ2: "bz2",
    M_LZ4: "lz4",
#    M_VULP: "vulp",
}

# name -> id (pure reverse map)
NAME_TO_METHOD = {name: mid for (mid, name) in METHOD_NAMES.items()}


# Separate registry for implementations: id -> impl
# (and optionally name -> impl if you like)
class MethodImpl:
    __slots__ = ("id", "name", "compress", "decompress", "level_min", "level_max")

    def __init__(self, mid, name, compress, decompress, level_min=0, level_max=9):
        self.id = int(mid)
        self.name = name
        self.compress = compress
        self.decompress = decompress
        self.level_min = int(level_min)
        self.level_max = int(level_max)


METHOD_IMPLS_BY_ID = {}  # int id -> MethodImpl
METHOD_IMPLS_BY_NAME = {}  # str name -> MethodImpl


def register_method(mid, name, compress, decompress, level_min=0, level_max=9):
    impl = MethodImpl(mid, name, compress, decompress, level_min, level_max)
    METHOD_IMPLS_BY_ID[mid] = impl
    METHOD_IMPLS_BY_NAME[name] = impl

"""
# ---------- VULP glue ----------
def vulp_compress(data: bytes, level: int = 5) -> bytes:
    # Map level to block size (fast, simple knob): 256 KiB .. 2 MiB
    if level is None:
        level = 5
    try:
        level = int(level)
    except Exception:
        level = 5
    if level < 0:
        level = 0
    if level > 12:
        level = 12

    base = 256 * 1024
    top = 2 * 1024 * 1024
    bs = base + ((top - base) * level) // 12

    out = bytearray()
    for i in range(0, len(data), bs):
        out += compress_block(data[i : i + bs])
    return bytes(out)


def vulp_decompress(blob: bytes) -> bytes:
    mv = memoryview(blob)
    off = 0
    out = bytearray()
    while off < len(blob):
        raw, off = decompress_block(mv, off)
        out += raw
    return bytes(out)


# Register VULP without clobbering the name->id map
register_method(
    M_VULP, "vulp", vulp_compress, vulp_decompress, level_min=0, level_max=12
)
"""


# Flags
F_ENCRYPTED=1<<0
F_SOLID=1<<1
F_TOCX=vx.F_TOCX        # TOC carries a block table (offsets, sizes, CRC32) - VFA 1.1

# Hash kind
H_NONE=0; H_SHA256=1; H_BLAKE3=2; H_XXH64=3

DEFAULT_SOLID_CHUNK_EXP = 26    # solid streams are cut into 64 MiB blocks (= the xz/lzma -9 dictionary) unless --solid-chunk-exp says otherwise
MAX_BLOCK_EXP = 30              # vx.MAX_BLOCK: keeps every block's compressed size well inside u32

def default_hash_kind():
    # Always SHA-256: it is in every Python's stdlib, so every reader can verify it.
    # (xxh64/blake3 archives from older builds are still read when the library is present.)
    return H_SHA256

def make_hasher(kind:int):
    if kind==H_XXH64:
        if not HAVE_XXH: raise RuntimeError("xxhash not installed")
        import xxhash as _xx; return _xx.xxh64()
    if kind==H_BLAKE3:
        if not HAVE_BLAKE3: raise RuntimeError("blake3 not installed")
        import blake3 as _b3; return _b3.blake3()
    if kind==H_SHA256:
        return hashlib.sha256()
    raise RuntimeError("bad hash kind")

def hasher_update(h, data:bytes, kind:int): h.update(data)
def hasher_digest(h, kind:int)->bytes:
    if kind==H_XXH64: return h.digest()+b"\x00"*24
    return h.digest()

def nonce_from(prefix12:bytes, index:int)->bytes:
    m=hashlib.sha256(); m.update(prefix12); m.update(struct.pack("<Q", index)); m.update(b"vfa-nonce"); return m.digest()[:12]

# ---------- Header ----------
@dataclass
class HeaderV1:
    version:int=VERSION; flags:int=0
    default_method:int=M_ZSTD if HAVE_ZSTD else M_ZLIB
    default_level:int=5; block_exp:int=22
    threads_hint:int=0; ram_mib_hint:int=0
    kdf_id:int=KDF_NONE; kdf_t:int=0; kdf_m:int=0; kdf_p:int=0
    salt:bytes=b"\x00"*16
    aead_id:int=AEAD_NONE; aead_nonce_prefix:bytes=b"\x00"*12
    reserved:bytes=b"\x00"*16
    def pack(self)->bytes:
        return b"".join([
            MAGIC, struct.pack("<H", self.version), struct.pack("<I", self.flags),
            struct.pack("<B", self.default_method), struct.pack("<B", self.default_level),
            struct.pack("<B", self.block_exp), struct.pack("<H", self.threads_hint),
            struct.pack("<I", self.ram_mib_hint),
            struct.pack("<B", self.kdf_id), struct.pack("<I", self.kdf_t),
            struct.pack("<I", self.kdf_m), struct.pack("<B", self.kdf_p),
            self.salt, struct.pack("<B", self.aead_id), self.aead_nonce_prefix, self.reserved
        ])

# Entry types
ET_FILE=0; ET_DIR=1; ET_SYMLINK=2; ET_HARDLINK=3

@dataclass
class FileEntry:
    path:str
    mode:int
    mtime:int
    size:int
    blocks:List[Tuple[int,int,int,int]] = field(default_factory=list)   # non-solid blocks
    start_off:int=0            # solid offset for files
    entry_type:int=ET_FILE     # 0=file,1=dir,2=symlink,3=hardlink
    meta_json:Optional[bytes]=None

@dataclass
class TOC:
    entries:List[FileEntry]=field(default_factory=list)
    def pack(self, solid: bool=False, block_recs=None)->bytes:
        """block_recs (frame_off, csz, usz, method, crc32) -> appended as the VTX1 extension (needs F_TOCX).
        Older readers stop after the entries and ignore it."""
        if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("TOC.pack: serializing archive index")
        if block_recs is not None:
            body = self.pack(solid)
            return body + vx.pack_tocx(block_recs, body)
        out=io.BytesIO(); out.write(struct.pack("<I", len(self.entries)))
        for e in self.entries:
            p=e.path.encode("utf-8")
            out.write(struct.pack("<H", len(p))); out.write(p)
            out.write(struct.pack("<I", e.mode))
            out.write(struct.pack("<Q", e.mtime))
            out.write(struct.pack("<Q", e.size))
            out.write(struct.pack("<I", len(e.blocks)))
            out.write(struct.pack("<B", e.entry_type))
            meta = e.meta_json or b""
            out.write(struct.pack("<I", len(meta)))
            if meta: out.write(meta)
            if solid:
                out.write(struct.pack("<Q", e.start_off))
            else:
                for (idx, usz, csz, meth) in e.blocks:
                    out.write(struct.pack("<Q", idx))
                    out.write(struct.pack("<I", usz))
                    out.write(struct.pack("<I", csz))
                    out.write(struct.pack("<B", meth))
        return out.getvalue()

# ---------- Crypto ----------
def kdf_derive_key(password:bytes, header:HeaderV1)->bytes:
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("kdf_derive_key: deriving archive data key")
    if header.kdf_id==KDF_ARGON2ID:
        argon2ll = vx._argon2()
        if argon2ll is None: raise RuntimeError("argon2-cffi not installed")
        return argon2ll.hash_secret_raw(
            secret=password, salt=header.salt,
            time_cost=header.kdf_t or 3, memory_cost=header.kdf_m or (256*1024),
            parallelism=header.kdf_p or 4, hash_len=32,
            type=argon2ll.Type.ID, version=argon2ll.ARGON2_VERSION)
    if header.kdf_id==KDF_SCRYPT:
        Scrypt = vx._crypto()[1]
        if Scrypt is None: raise RuntimeError("cryptography not installed")
        return Scrypt(salt=header.salt, length=32, n=header.kdf_t or (1<<15),
                      r=header.kdf_m or 8, p=header.kdf_p or 1).derive(password)
    raise RuntimeError("Archive not password-protected")

def aead_encrypt(key:bytes, header:HeaderV1, index:int, plaintext:bytes, aad:bytes=b"")->bytes:
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace(f"aead_encrypt: encrypting record index={index}")
    AESGCM = vx._crypto()[0]
    if header.aead_id!=AEAD_AESGCM or AESGCM is None: raise RuntimeError("AESGCM unavailable")
    return AESGCM(key).encrypt(nonce_from(header.aead_nonce_prefix, index), plaintext, aad)
def aead_decrypt(key:bytes, header:HeaderV1, index:int, ciphertext:bytes, aad:bytes=b"")->bytes:
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace(f"aead_decrypt: decrypting record index={index}")
    AESGCM = vx._crypto()[0]
    if header.aead_id!=AEAD_AESGCM or AESGCM is None: raise RuntimeError("AESGCM unavailable")
    return AESGCM(key).decrypt(nonce_from(header.aead_nonce_prefix, index), ciphertext, aad)

# ---------- Compression ----------
def compress_block(method:int, level:int, data:bytes)->bytes:
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace(f"compress_block: method={METHOD_NAMES.get(method, method)} raw={len(data)} level={level}")
    if method==M_NONE: return data
    if method==M_ZLIB: return zlib.compress(data, level if 1<=level<=9 else 6)
    if method==M_LZMA:
        preset=max(0,min(9,level));
        return lzma.compress(data, format=lzma.FORMAT_ALONE, preset=preset)
        # LZMA ALONE
    if method==M_XZ:
        preset=max(0,min(9,level));
        return lzma.compress(data, format=lzma.FORMAT_XZ, preset=preset)
        # LZMA XZ
    if method==M_BROTLI:
        if not HAVE_BROTLI: raise RuntimeError("brotli not installed")
        return brotli.compress(data, quality=max(0,min(11,level)))
    if method==M_ZSTD:
        if not HAVE_ZSTD: raise RuntimeError("zstandard not installed")
        return zstd.ZstdCompressor(level=max(-5,min(22,level))).compress(data)
    if method==M_BZ2:
        return bz2.compress(data, compresslevel=max(1, min(9, level if level else 9)))
    if method==M_LZ4:
        if not HAVE_LZ4:
            raise RuntimeError("lz4 not installed (pip install lz4)")
        return lz4f.compress(data, compression_level=max(0, min(16, level if level else 9)))
    raise RuntimeError("unknown method")

def decompress_block(method:int, data:bytes)->bytes:
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace(f"decompress_block: method={METHOD_NAMES.get(method, method)} payload={len(data)}")
    if method==M_NONE: return data
    if method==M_ZLIB: return zlib.decompress(data)
    if method==M_LZMA: return lzma.decompress(data, format=lzma.FORMAT_ALONE)
    if method==M_XZ: return lzma.decompress(data, format=lzma.FORMAT_XZ)
    if method==M_BROTLI:
        if not HAVE_BROTLI: raise RuntimeError("brotli not installed")
        return brotli.decompress(data)
    if method==M_ZSTD:
        if not HAVE_ZSTD: raise RuntimeError("zstandard not installed")
        return zstd.ZstdDecompressor().decompress(data)
    if method==M_BZ2:
        return bz2.decompress(data)
    if method==M_LZ4:
        if not HAVE_LZ4:
            raise RuntimeError("lz4 not installed (pip install lz4)")
        return lz4f.decompress(data)
    raise RuntimeError("unknown method")

# ---------- Footer ----------
def write_footer(bw:io.BufferedWriter, toc_offset:int, toc_size:int, hash_kind:int, digest:bytes):
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("write_footer: writing digest and end marker")
    bw.write(struct.pack("<Q", toc_offset)); bw.write(struct.pack("<I", toc_size))
    bw.write(struct.pack("<B", hash_kind))
    if len(digest)==32: bw.write(digest)
    else: bw.write(digest[:32].ljust(32,b"\x00"))
    bw.write(END_MAGIC)

# (reading lives in vfa_extract.Container)

# ---------- Walkers & Metadata ----------
def iter_tree(paths: List[str]):
    """Yield (pathlib.Path, lstat, entry_type). Includes dirs (even empty), symlinks, files."""
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("iter_tree: walking input paths")
    for p in paths:
        pth = pathlib.Path(p)
        if pth.is_dir():
            for root, dirs, files in os.walk(pth, onerror=lambda e: LOGGER.warning(f"Skipped a folder that cannot be read: {e}")):
                # os.walk lists entries in filesystem order (NTFS: alphabetical, ext4: hash order). Sort them so the
                # entry order - and with it the packing of solid streams - is the same on every machine. (Stored
                # metadata such as modes and timestamps is per-machine by design, so archive bytes can still differ.)
                dirs.sort(); files.sort()
                rp = pathlib.Path(root)
                for d in dirs:                        # os.walk does not follow these, and they are not stored
                    if os.path.islink(os.path.join(root, d)): LOGGER.warning(f"Left out {rp / d}: links to folders are not archived")
                st = rp.lstat()
                yield rp, st, ET_DIR
                for name in files:
                    fp = rp / name
                    stf = fp.lstat()
                    if stat.S_ISLNK(stf.st_mode):
                        yield fp, stf, ET_SYMLINK
                    elif stat.S_ISREG(stf.st_mode):
                        yield fp, stf, ET_FILE
        else:
            st = pth.lstat()
            if stat.S_ISLNK(st.st_mode):
                yield pth, st, ET_SYMLINK
            elif stat.S_ISDIR(st.st_mode):
                yield pth, st, ET_DIR
            elif stat.S_ISREG(st.st_mode):
                yield pth, st, ET_FILE

# Hardlink table (Linux): map (dev, ino) -> first path
def hl_key(st):
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("hl_key: checking inode identity")
    return (getattr(st, "st_dev", None), getattr(st, "st_ino", None))

def posix_capture_meta(path:str, st)->dict:
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("posix_capture_meta: capturing Unix metadata")
    meta={"posix":{
        "uid": getattr(st,"st_uid",0),
        "gid": getattr(st,"st_gid",0),
        "mode": st.st_mode & 0o7777,
        "atime_ns": getattr(st,"st_atime_ns", int(st.st_atime*1e9)),
        "mtime_ns": getattr(st,"st_mtime_ns", int(st.st_mtime*1e9)),
        "ctime_ns": getattr(st,"st_ctime_ns", int(st.st_ctime*1e9))
    }}
    return meta

def list_xattrs(path:str, follow_symlinks:bool)->Dict[str,bytes]:
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("list_xattrs: reading extended attributes")
    out={}
    if hasattr(os, "listxattr") and hasattr(os, "getxattr"):
        try:
            names = os.listxattr(path, follow_symlinks=follow_symlinks)
            for n in names:
                try:
                    v = os.getxattr(path, n, follow_symlinks=follow_symlinks)
                    out[n]=v
                except Exception: pass
        except Exception: pass
    return out

def apply_xattrs(path:str, xattrs:Dict[str,bytes], follow_symlinks:bool):
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("apply_xattrs: restoring extended attributes")
    if hasattr(os, "setxattr"):
        for n,v in xattrs.items():
            try: os.setxattr(path, n, v, follow_symlinks=follow_symlinks)
            except Exception: pass

def getfacl_dump(path:str)->Optional[str]:
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("getfacl_dump: capturing POSIX ACL")
    try:
        r = subprocess.run(["getfacl","--absolute-names","--tabs","-p","--", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if r.returncode==0: return r.stdout.decode("utf-8", "replace")
    except Exception: pass
    return None

def setfacl_restore(text:str, path:str):
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("setfacl_restore: restoring POSIX ACL")
    try:
        p = subprocess.Popen(["setfacl","--restore=-"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        p.communicate(input=text.encode("utf-8", "replace"))
    except Exception: pass

def selinux_get(path:str, follow_symlinks:bool)->Optional[bytes]:
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("selinux_get: reading SELinux context")
    try:
        return os.getxattr(path, "security.selinux", follow_symlinks=follow_symlinks)
    except Exception:
        return None

def fallocate_punch_hole(fd:int, offset:int, length:int):
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("fallocate_punch_hole: attempting sparse-hole restore")
    # Linux only, best-effort
    if not LIN: return
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        FALLOC_FL_KEEP_SIZE = 0x01
        FALLOC_FL_PUNCH_HOLE = 0x02
        res = libc.fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, ctypes.c_longlong(offset), ctypes.c_longlong(length))
        if res!=0: pass
    except Exception: pass

def detect_sparse(path:str)->List[Tuple[int,int]]:
    """Return list of (offset,length) holes using SEEK_HOLE/SEEK_DATA if supported; else []"""
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("detect_sparse: scanning file holes")
    holes=[]
    if not LIN: return holes
    try:
        with open(path, "rb") as f:
            size = f.seek(0, os.SEEK_END)
            pos = 0
            while pos < size:
                data_off = os.lseek(f.fileno(), pos, os.SEEK_DATA)
                if data_off is None: break
                if data_off>pos:
                    holes.append((pos, data_off-pos))
                pos = os.lseek(f.fileno(), data_off, os.SEEK_HOLE)
                if pos is None: break
    except Exception:
        return []
    return holes

# ---------- Windows meta helpers ----------
def win_capture_meta(path:str)->dict:
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("win_capture_meta: capturing Windows metadata")
    meta={}
    if not (WIN and HAVE_WIN32): return meta
    try:
        attrs = win32file.GetFileAttributesW(path)
        meta["attrs"]=int(attrs)
        h = win32file.CreateFile(
            path, win32con.GENERIC_READ,
            win32con.FILE_SHARE_READ|win32con.FILE_SHARE_WRITE|win32con.FILE_SHARE_DELETE,
            None, win32con.OPEN_EXISTING,
            win32con.FILE_FLAG_BACKUP_SEMANTICS, None
        )
        try:
            ct, at, wt = win32file.GetFileTime(h)
            to_ts = lambda ft: int(ft.timestamp())
            meta["ctime"]=to_ts(ct); meta["atime"]=to_ts(at); meta["mtime"]=to_ts(wt)
        finally:
            h.Close()
        sd = win32security.GetFileSecurity(path,
            win32security.OWNER_SECURITY_INFORMATION|
            win32security.GROUP_SECURITY_INFORMATION|
            win32security.DACL_SECURITY_INFORMATION)
        meta["sddl"] = sd.GetSecurityDescriptorSddlForm(
            win32security.OWNER_SECURITY_INFORMATION|
            win32security.GROUP_SECURITY_INFORMATION|
            win32security.DACL_SECURITY_INFORMATION
        )
        # ADS
        ads=[]
        try:
            for s in win32file.FindStreamsW(path):
                name = s[0]
                if name in (":$DATA", "::$DATA"): continue
                try:
                    with open(path + name, "rb") as sf:
                        data = sf.read()
                        if len(data) <= 16*1024*1024:
                            ads.append({"name": name, "hex": data.hex()})
                        else:
                            ads.append({"name": name, "hex": None, "size": len(data)})
                except Exception:
                    ads.append({"name": name, "hex": None})
        except Exception:
            pass
        if ads: meta["ads"]=ads
    except Exception: pass
    return meta

def _safe_ads_name(name) -> bool:
    # ":stream:$DATA" - anything with a path separator could write outside the file it belongs to
    return isinstance(name, str) and name.startswith(":") and not any(c in name for c in "\\/\x00") and ".." not in name

def win_apply_meta(path:str, meta:dict, is_dir:bool, full:bool=False):
    """Attributes and timestamps always; owner/DACL (sddl) and alternate data streams only with full=True
    (vfa x --winmeta), because they let an archive decide who may write the extracted files."""
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("win_apply_meta: restoring Windows metadata")
    if not (WIN and HAVE_WIN32): return
    if not full:
        meta = {k: v for k, v in meta.items() if k not in ("sddl", "ads")}
    try:
        if "attrs" in meta:
            win32file.SetFileAttributesW(path, int(meta["attrs"]))
    except Exception: pass
    if any(k in meta for k in ("ctime","atime","mtime")):
        try:
            h = win32file.CreateFile(
                path, win32con.GENERIC_WRITE,
                win32con.FILE_SHARE_READ|win32con.FILE_SHARE_WRITE|win32con.FILE_SHARE_DELETE,
                None, win32con.OPEN_EXISTING, win32con.FILE_FLAG_BACKUP_SEMANTICS, None
            )
            def to_ft(ts): return pywintypes.Time(float(ts))
            ct = to_ft(meta.get("ctime")) if "ctime" in meta else None
            at = to_ft(meta.get("atime")) if "atime" in meta else None
            mt = to_ft(meta.get("mtime")) if "mtime" in meta else None
            win32file.SetFileTime(h, ct, at, mt); h.Close()
        except Exception: pass
    if "sddl" in meta:
        try:
            sd = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
                meta["sddl"], win32security.SDDL_REVISION_1)
            win32security.SetFileSecurity(path,
                win32security.DACL_SECURITY_INFORMATION|
                win32security.OWNER_SECURITY_INFORMATION|
                win32security.GROUP_SECURITY_INFORMATION, sd)
        except Exception: pass
    if "ads" in meta:
        for s in meta["ads"]:
            try:
                if not _safe_ads_name(s.get("name")):
                    LOGGER.warning(f"Skipping unsafe alternate data stream name {s.get('name')!r} on {path}")
                    continue
                if s.get("hex") is not None:
                    data = bytes.fromhex(s["hex"])
                    with open(path + s["name"], "wb") as sf: sf.write(data)
            except Exception: pass

# ---------- Core helpers ----------
def _set_mtime(path, e):
    ns = e["mtime"] * 1_000_000_000 + e.get("mtime_ns", 0)
    try: os.utime(path, ns=(ns, ns))
    except Exception: pass

def _wants_password(args) -> bool:
    return bool(getattr(args, "password", False) or getattr(args, "password_env", None) or getattr(args, "password_file", None))

def get_password(args) -> bytes:
    """--password-env VAR / --password-file FILE for scripts and tests, otherwise an interactive prompt.
    The creation window has asked already and sets args.password_text."""
    if getattr(args, "password_text", None) is not None: return args.password_text.encode("utf-8")
    if getattr(args, "password_env", None):
        v = os.environ.get(args.password_env)
        if v is None: raise SystemExit(f"Environment variable {args.password_env} is not set")
        return v.encode("utf-8")
    if getattr(args, "password_file", None):
        with open(args.password_file, "r", encoding="utf-8") as pf:
            return pf.read().rstrip("\r\n").encode("utf-8")
    return getpass.getpass("Password: ").encode("utf-8")

def _unlock(c: "vx.Container", args):
    pw = None
    if c.encrypted:
        if not _wants_password(args): raise SystemExit("Archive is encrypted; use --password (or --password-env/--password-file)")
        pw = get_password(args).decode("utf-8")
    c.unlock(pw)

def _recompute_hash_until(bf, upto:int, hash_kind:int)->bytes:
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("_recompute_hash_until: hashing archive prefix")
    bf.seek(0); h=make_hasher(hash_kind); done=0
    while done<upto:
        chunk=bf.read(min(1024*1024, upto-done))
        if not chunk: break
        hasher_update(h, chunk, hash_kind); done += len(chunk)
    return hasher_digest(h, hash_kind)

def _read_pieces(path:str, piece:int=1<<20):
    """Yield a file's bytes in pieces until EOF (never trusts the size from stat)."""
    with open(path, "rb") as fr:
        while True:
            b = fr.read(piece)
            if not b: return
            yield b

class _BlockSink:
    """Writes [u32 len][u8 method][payload] frames and records the VTX1 block table
    (frame offset, compressed size, uncompressed size, method, CRC32 of the uncompressed data)."""
    def __init__(self, f, header, key, hasher=None, index=0, recs=None):
        self.f=f; self.header=header; self.key=key; self.hasher=hasher; self.index=index
        self.recs = recs if recs is not None else []
    def put(self, method:int, level:int, chunk:bytes):
        comp = compress_block(method, level, chunk)
        return self.put_compressed(method, chunk, comp)
    def put_compressed(self, method:int, chunk:bytes, comp:bytes):
        off = self.f.tell()
        payload = comp if self.key is None else aead_encrypt(self.key, self.header, self.index, comp, aad=b"vfa-data")
        if len(payload) > 0xFFFFFFFF: raise SystemExit("A compressed block exceeded 4 GiB; use a smaller --block-exp")
        frame = struct.pack("<IB", len(payload), method)
        self.f.write(frame); self.f.write(payload)
        if self.hasher is not None:
            hasher_update(self.hasher, frame, default_hash_kind()); hasher_update(self.hasher, payload, default_hash_kind())
        self.recs.append((off, len(payload), len(chunk), method, vx.crc32(chunk)))
        idx = self.index; self.index += 1
        if LOGGER.level >= VLog.LEVELS["trace"]:
            LOGGER.trace(f"_BlockSink.put: block={idx} raw={len(chunk)} stored={len(payload)} method={METHOD_NAMES.get(method, method)}")
        return (idx, len(chunk), len(payload), method)

class _SolidStream:
    """Buffers the solid byte stream and emits a block every chunk_size bytes, so memory stays at about one block."""
    def __init__(self, sink:_BlockSink, method:int, level:int, chunk_size:int, executor=None, max_pending:int=1):
        self.sink=sink; self.method=method; self.level=level; self.cs=chunk_size; self.buf=bytearray(); self.pos=0
        self.executor = executor; self.max_pending = max(1, max_pending); self.pending = deque()
    def _drain_one(self):
        raw, future = self.pending.popleft()
        self.sink.put_compressed(self.method, raw, future.result())
    def _emit(self, chunk:bytes):
        if self.executor is None:
            self.sink.put(self.method, self.level, chunk)
            return
        self.pending.append((chunk, self.executor.submit(compress_block, self.method, self.level, chunk)))
        if len(self.pending) >= self.max_pending:
            self._drain_one()
    def write(self, data:bytes, progress=None):
        self.pos += len(data); mv = memoryview(data)
        while len(mv):
            take = min(self.cs - len(self.buf), len(mv))
            self.buf += mv[:take]; mv = mv[take:]
            if len(self.buf) == self.cs:
                chunk = bytes(self.buf); self.buf = bytearray()    # release the buffer before compressing
                self._emit(chunk); del chunk
                if LOGGER.level >= VLog.LEVELS["trace"]:
                    LOGGER.trace(f"_SolidStream.write: emitted full block raw={self.cs} stream_pos={self.pos}")
        if progress is not None: progress(len(data))
    def flush(self):
        if self.buf:
            chunk = bytes(self.buf); self.buf = bytearray()
            self._emit(chunk)
            if LOGGER.level >= VLog.LEVELS["trace"]:
                LOGGER.trace(f"_SolidStream.flush: emitted final block raw={len(chunk)} stream_pos={self.pos}")
        while self.pending:
            self._drain_one()

def _parallel_blocks(sink:_BlockSink, method:int, level:int, chunks, executor, max_pending:int):
    """Compress chunks concurrently, but yield completed blocks in input order."""
    if executor is None:
        for chunk in chunks:
            yield sink.put(method, level, chunk)
        return
    pending = deque()
    for chunk in chunks:
        pending.append((chunk, executor.submit(compress_block, method, level, chunk)))
        if len(pending) >= max_pending:
            raw, future = pending.popleft()
            yield sink.put_compressed(method, raw, future.result())
    while pending:
        raw, future = pending.popleft()
        yield sink.put_compressed(method, raw, future.result())

def _check_exp(name:str, v, lo:int):
    if v is not None and not (lo <= int(v) <= MAX_BLOCK_EXP):
        raise SystemExit(f"{name} must be between {lo} and {MAX_BLOCK_EXP}")

def _scan_inputs(items, args):
    """Yield (entry_type, name, path, stat, meta_json_bytes|None) for the archive, capturing the metadata the flags ask
    for. name is the path stored in the archive: the input path as given, unless args.stored_name maps it. Symlinks are recorded (Linux), and later links to an already-seen inode become hardlink entries."""
    hardlinks: Dict[Tuple[int,int], str] = {}
    stored_name = getattr(args, "stored_name", None) or str
    for fp, st, et in items:
        rel = str(fp); name = stored_name(fp)
        meta_obj = {}
        if LIN and args.posixmeta:
            meta_obj.update(posix_capture_meta(rel, st))
        if WIN and args.winmeta:
            meta_obj["win"] = win_capture_meta(rel)
        if LIN and args.xattrs:
            x = list_xattrs(rel, follow_symlinks=False)
            if x:
                meta_obj["xattrs"] = {k: v.hex() for k,v in x.items()}
        if LIN and args.selinux:
            sctx = selinux_get(rel, follow_symlinks=False)
            if sctx is not None:
                meta_obj.setdefault("xattrs", {})["security.selinux"] = sctx.hex()
                meta_obj["selinux"] = sctx.decode("utf-8","ignore")
        enc = lambda: json.dumps(meta_obj, ensure_ascii=False).encode("utf-8") if meta_obj else None
        if et == ET_DIR:
            LOGGER.trace(f"Discovered directory {rel}")
            yield ET_DIR, name, rel, st, enc(); continue
        if et == ET_SYMLINK and LIN:            # elsewhere a symlink is archived as the file it points to (as before)
            meta_obj["link_target"] = os.readlink(rel)
            LOGGER.trace(f"Recorded symlink {rel} -> {meta_obj['link_target']}")
            yield ET_SYMLINK, name, rel, st, enc(); continue
        if LIN and getattr(st, "st_nlink", 1) > 1:
            key_hl = hl_key(st)
            if key_hl in hardlinks:
                meta_obj["hardlink_to"] = hardlinks[key_hl]
                LOGGER.trace(f"Recorded hardlink {rel} -> {hardlinks[key_hl]}")
                yield ET_HARDLINK, name, rel, st, enc(); continue
            hardlinks[key_hl] = name
        if LIN and args.sparse and stat.S_ISREG(st.st_mode):
            holes = detect_sparse(rel)
            if holes: meta_obj["holes"] = holes
        yield ET_FILE, name, rel, st, enc()

def _collect_items(args, solid: bool):
    items = args.items if getattr(args, "items", None) is not None else list(iter_tree(args.inputs))
    if solid and args.solid_by == "ext":
        items.sort(key=lambda it: (it[0].suffix.lower(), str(it[0])))
    return items

# ---------- Commands ----------
def _use_mesh(choice, coder) -> bool:
    """--stl, --obj, --3mf, --ply, --fbx and --glb: on, or auto with --method cm."""
    import vfa2
    return choice == "on" or (choice == "auto" and coder == vfa2.CODER_CM)

def _v2_settings(args):
    """The VFA2 compression options shared by create and append: (coder, filter, chunk size)."""
    import vfa2
    if args.method not in (None, "lz", "cm", "tans", "none", "stored"):
        raise SystemExit(f"VFA2 has the coders 'lz' (default), 'cm', 'tans' and 'stored'/'none'; --method {args.method} is a VFA1 method")
    coder = {"none": 0, "stored": 0, "tans": 1, "cm": vfa2.CODER_CM}.get(args.method, vfa2.CODER_LZ)
    if coder in (vfa2.CODER_LZ, vfa2.CODER_CM) and not vfa2.NATIVE:
        raise SystemExit(f"--method {args.method or 'lz'} needs the C codec: {vfa2.NATIVE_PROBLEM}. "
                         "(--method tans works without it, slowly.)")
    if coder == vfa2.CODER_CM:
        LOGGER.info(f"vulp-cm: maximum compression; each chunk keeps vulp-lz where CM does not win. CM chunks "
                    f"decode at about 1 MB/s and need about {13 << vfa2.cm_bits(args.level) >> 20} MiB to decode.")
    for name in ("stl", "obj", "3mf", "ply", "fbx", "glb"):
        if getattr(args, name) == "on" and coder not in (vfa2.CODER_LZ, vfa2.CODER_CM): raise SystemExit(f"--{name} on needs --method lz or cm")
    try: filt = vfa2.parse_filter(args.filter)
    except ValueError as e: raise SystemExit(str(e))
    if coder == 0 and filt is None: filt = (0, b"")
    if coder == 1 and not vfa2.NATIVE:
        LOGGER.warning(f"Using the very slow pure-Python reference coder: {vfa2.NATIVE_PROBLEM}")
    _check_exp("--chunk-exp", args.chunk_exp, 12)
    chunk_size = 1 << args.chunk_exp
    return coder, filt, chunk_size

def _largest_mesh(items, is_mesh, limit=None, small=1 << 20) -> int:
    """Size of the largest file among items for which is_mesh(path, first 4 KiB, size), for the memory estimate; small
    stands for all smaller ones, whose meshes need little next to the coder's tables. limit: ignore larger files."""
    sizes = []
    for path, st, et in items:
        if et == ET_SYMLINK and not LIN:                  # archived as the file it points to
            try: st = os.stat(path)
            except OSError: continue
        elif et != ET_FILE: continue
        if st.st_size > small and (limit is None or st.st_size <= limit): sizes.append((st.st_size, str(path)))
    for size, path in sorted(sizes, reverse=True):
        try:
            with open(path, "rb") as f: head = f.read(1 << 12)
        except OSError: continue                          # reported when the file is added
        if is_mesh(path, head, size): return size
    return small

def _v2_workers(args, items, coder, chunk_size) -> int:
    """Worker threads for packing items within the memory budget."""
    import vfa2
    extra = vfa2.cm_model_bytes(vfa2.cm_bits(args.level)) if coder == vfa2.CODER_CM else 0
    if _use_mesh(args.stl, coder):
        size = _largest_mesh(items, lambda path, head, size: vfa2.stl_triangles(head, size))
        extra = max(extra, vfa2.stl_model_bytes(min(chunk_size, vfa2.STL_CHUNK, size)))
    if _use_mesh(args.obj, coder):
        limit = min(chunk_size, vfa2.OBJ_CHUNK); size = _largest_mesh(items, lambda path, head, size: vfa2.is_obj(path, head), limit)
        extra = max(extra, vfa2.obj_model_bytes(min(limit, size)))
    if _use_mesh(getattr(args, "3mf"), coder):
        limit = min(chunk_size, vfa2.MF_CHUNK); size = _largest_mesh(items, lambda path, head, size: vfa2.is_3mf(path, head), limit, 1 << 16)
        extra = max(extra, vfa2.mf_model_bytes(min(limit, size), vfa2.cm_bits(args.level) if coder == vfa2.CODER_CM else 0))
    if _use_mesh(args.ply, coder):
        limit = min(chunk_size, vfa2.MESH_CHUNK); size = _largest_mesh(items, lambda path, head, size: vfa2.is_ply(path, head), limit)
        extra = max(extra, vfa2.mesh_model_bytes(min(limit, size), vfa2.cm_bits(args.level) if coder == vfa2.CODER_CM else 0))
    if _use_mesh(args.fbx, coder):
        limit = min(chunk_size, vfa2.MESH_CHUNK); size = _largest_mesh(items, lambda path, head, size: vfa2.is_fbx(path, head), limit, 1 << 16)
        extra = max(extra, vfa2.scene_model_bytes(min(limit, size), vfa2.cm_bits(args.level) if coder == vfa2.CODER_CM else 0))
    if _use_mesh(args.glb, coder):                        # (the writer unpacks nothing here: the image is as large as the file)
        limit = min(chunk_size, vfa2.MESH_CHUNK); size = min(limit, _largest_mesh(items, lambda path, head, size: vfa2.is_glb(path, head), limit, 1 << 16))
        extra = max(extra, vfa2.mesh_model_bytes(size, vfa2.cm_bits(args.level) if coder == vfa2.CODER_CM else 0) + 3 * size + 24 * min(size, vfa2.GLB_JSON))
    workers = _parallel_workers(args.threads, chunk_size, args.max_ram_mib, enabled=coder != 0, extra_bytes=extra)
    if workers > 1:
        LOGGER.info(f"Parallel compression enabled: {workers} worker threads, up to {_parallel_pending(workers)} chunks in flight")
    return workers

def _v2_write(f, items, args, settings, writer=None, **kw):
    """Write (or, with base=, append to) a VFA2 archive in f and close it. Returns the Writer2."""
    import vfa2
    coder, filt, chunk_size = settings
    workers = _v2_workers(args, items, coder, chunk_size)
    file_items = [it for it in items if it[2] == ET_FILE]
    prog = Progress(len(file_items), sum(int(getattr(st, "st_size", 0)) for _, st, _ in file_items), live=bool(args.solid),
                    notify=getattr(args, "on_progress", None))
    nfiles = 0; total = 0; t0 = time.time()
    with (ThreadPoolExecutor(max_workers=workers) if workers > 1 else nullcontext()) as executor:
        w = (writer or vfa2.Writer2)(f, chunk_size=chunk_size, solid=args.solid, coder=coder, filt=filt,
                         level=args.level, dedup=not args.no_dedup, cdc=not args.no_dedup, stl=_use_mesh(args.stl, coder), obj=_use_mesh(args.obj, coder),
                         mf=_use_mesh(getattr(args, "3mf"), coder), ply=_use_mesh(args.ply, coder), fbx=_use_mesh(args.fbx, coder), glb=_use_mesh(args.glb, coder),
                         progress=prog.update, executor=executor, max_pending=_parallel_pending(workers), **kw)
        for et, name, rel, st, meta in _scan_inputs(items, args):
            mode = st.st_mode & 0o7777; ns = st.st_mtime_ns
            if et == ET_DIR: w.add_dir(name, mode, 0, meta, mtime_ns=ns)
            elif et in (ET_SYMLINK, ET_HARDLINK):
                w.add_link(name, et == ET_HARDLINK, mode, 0, meta, mtime_ns=ns)
                if et == ET_HARDLINK:
                    prog.begin_file(rel, st.st_size); prog.update(st.st_size); prog.finish_file()
            else:
                prog.begin_file(rel, st.st_size)
                with open(rel, "rb") as fr: n = w.add_file(name, mode, 0, fr, meta, mtime_ns=ns)
                prog.update(n - prog.current_done)        # models go to the mesh coders whole, without calling progress
                if n != st.st_size: LOGGER.warning(f"{rel} changed size while being archived ({st.st_size} -> {n} bytes)")
                prog.finish_file()
                nfiles += 1; total += n
        w.close()
    prog.finish()
    LOGGER.info(f"Done in {time.time() - t0:.2f}s | files {nfiles} | src {human_bytes(total)} | chunks {len(w.chunks)} | arch {human_bytes(w.pos)}"
                + (f" | dedup {w.dedup_segments} segments, {human_bytes(w.dedup_bytes)}" if w.cdc else ""))
    return w

def _add_recovery(f, percent):
    import vfa2_recovery
    t0 = time.time(); lay = vfa2_recovery.add(f, percent)
    LOGGER.info(f"Recovery data: {lay}, in {time.time() - t0:.2f}s")
    print(f"Added recovery data: {lay}")

def _percent(s):
    """--recovery: whole percent of the archive's size, 0 for none."""
    try: n = int(s.rstrip("%"))
    except ValueError: n = -1
    if not 0 <= n <= 100: raise argparse.ArgumentTypeError(f"{s!r} is not a whole number from 0 to 100")
    return n

def cmd_create_v2(args):
    """VFA2 (see VFA2.md). Coders: lz (default), cm (vulp-cm where it beats lz), tans or stored; filter per chunk: auto (default) or forced with
    --filter; content-defined dedup across chunks unless --no-dedup or encrypting."""
    import vfa2
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("cmd_create_v2: creating VFA2 archive")
    vfa2.set_logger(LOGGER)
    settings = _v2_settings(args)
    pw = get_password(args) if _wants_password(args) else None
    items = _collect_items(args, args.solid)
    if args.checkpoint: return _create_checkpointed(items, args, settings, pw)
    if args.recovery and os.path.exists(args.output) and not os.path.isfile(args.output):
        raise SystemExit("--recovery needs an ordinary output file: the recovery data is put in front of the finished archive")
    with open(args.output, "w+b" if args.recovery else "wb") as f:
        w = _v2_write(f, items, args, settings, password=pw,
                      kdf=(args.kdf_time or 3, args.kdf_mem_kib or 256 * 1024, args.kdf_parallel or 4))
        if args.recovery: _add_recovery(f, args.recovery)
    print(f"Created {args.output} (VFA2) with {len(w.entries)} entry(s), {len(w.chunks)} chunk(s). Solid={bool(args.solid)}")

def _create_checkpointed(items, args, settings, pw):
    """Create with --checkpoint: finished chunks are kept, so the same command goes on where this one was stopped."""
    import vfa2
    out = os.path.realpath(args.output); mine = []; w = None
    if os.path.lexists(out) and not os.path.isfile(out): raise SystemExit("--checkpoint needs an ordinary output file")
    for ext in ("", vfa2.CP_STORE, vfa2.CP_LOG, vfa2.CP_NEW):
        try: mine.append(os.stat(out + ext))
        except OSError: pass
    kept = []
    for it in items:                                      # the output can be inside a folder being packed
        if it[2] == ET_FILE and any(os.path.samestat(it[1], s) for s in mine): LOGGER.warning(f"Skipping {it[0]}: it belongs to the archive being created")
        else: kept.append(it)
    def writer(_, **kw):
        nonlocal w
        w = vfa2.CheckpointWriter(out, **kw)
        if w.n_saved: print(f"Continuing {args.output}: {w.n_saved} chunk(s), {human_bytes(w.store_end)}, are finished already", flush=True)
        return w
    try:
        _v2_write(None, kept, args, settings, writer=writer, password=pw,
                  kdf=(args.kdf_time or 3, args.kdf_mem_kib or 256 * 1024, args.kdf_parallel or 4))
        if args.recovery: w.detach(args.recovery); _add_recovery(w.f, args.recovery)
        try: w.commit()
        except PermissionError as e:
            locked = WIN and os.path.exists(out) and not os.stat(out).st_mode & stat.S_IWRITE     # elsewhere this prevents nothing
            raise SystemExit(f"Cannot replace {args.output} ({'it is read-only' if locked else 'is it open in another program?'}): {e}")
    except BaseException as e:
        if w is not None:
            w.release(); print(f"vfa: {args.output} is not finished. Run the same command again to continue.", file=sys.stderr)
        if isinstance(e, KeyboardInterrupt): raise SystemExit(130)
        if isinstance(e, OSError): raise SystemExit(f"vfa: error: {e}")        # a full disk, an unreadable file
        raise
    if w.damaged: LOGGER.warning(f"{w.damaged} saved chunk(s) were damaged and have been made again")
    print(f"Created {args.output} (VFA2) with {len(w.entries)} entry(s), {len(w.chunks)} chunk(s). Solid={bool(args.solid)}"
          + (f". {w.reused} chunk(s) ({human_bytes(w.reused_bytes)} of files) were finished before the interruption" if w.reused else ""))

def cmd_create(args):
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace(f"cmd_create: dispatching format={args.format}")
    if args.format == "vfa2": return cmd_create_v2(args)
    if args.method in ("tans", "lz", "cm"): raise SystemExit(f"--method {args.method} is a VFA2 coder; add --format vfa2")
    if args.filter != "auto": raise SystemExit("--filter applies to --format vfa2 only")
    if args.checkpoint: raise SystemExit("--checkpoint applies to --format vfa2 only")
    if args.recovery: raise SystemExit("--recovery applies to --format vfa2 only")
    if args.stl != "auto": raise SystemExit("--stl applies to --format vfa2 only")
    if args.obj != "auto": raise SystemExit("--obj applies to --format vfa2 only")
    if getattr(args, "3mf") != "auto": raise SystemExit("--3mf applies to --format vfa2 only")
    if args.ply != "auto": raise SystemExit("--ply applies to --format vfa2 only")
    if args.fbx != "auto": raise SystemExit("--fbx applies to --format vfa2 only")
    if args.glb != "auto": raise SystemExit("--glb applies to --format vfa2 only")
    if args.method is None: args.method = "zstd" if HAVE_ZSTD else "zlib"
    if args.method == "stored": args.method = "none"
    _check_exp("--block-exp", args.block_exp, 12); _check_exp("--solid-chunk-exp", args.solid_chunk_exp, 16)
    block_size=1<<args.block_exp; method=NAME_TO_METHOD.get(args.method)
    if method is None: raise SystemExit(f"Unknown method {args.method}")
    header=HeaderV1(); header.default_method=method; header.default_level=args.level
    header.block_exp=args.block_exp; header.threads_hint=args.threads; header.ram_mib_hint=args.max_ram_mib
    header.flags |= F_TOCX
    if args.solid: header.flags |= F_SOLID
    key=None
    if _wants_password(args):
        if not vx.HAVE_AESGCM: raise SystemExit("cryptography not installed; cannot encrypt")
        if vx.HAVE_ARGON2:
            header.kdf_id=KDF_ARGON2ID; header.kdf_t=args.kdf_time or 3; header.kdf_m=args.kdf_mem_kib or (256*1024); header.kdf_p=args.kdf_parallel or 4
        else:
            header.kdf_id=KDF_SCRYPT; header.kdf_t=args.scrypt_n or (1<<15); header.kdf_m=args.scrypt_r or 8; header.kdf_p=args.scrypt_p or 1
        header.salt=os.urandom(16); header.aead_id=AEAD_AESGCM; header.aead_nonce_prefix=os.urandom(12); header.flags |= F_ENCRYPTED
        LOGGER.info("Encryption enabled (AES-256-GCM).")
        key=kdf_derive_key(get_password(args), header)

    toc=TOC()
    hk = default_hash_kind()

    # a worker holds one unit: a solid chunk, or one block of a non-solid file
    chunk_exp = int(args.solid_chunk_exp if args.solid_chunk_exp is not None else DEFAULT_SOLID_CHUNK_EXP)
    unit_size = 1 << chunk_exp if args.solid else block_size
    workers = _parallel_workers(args.threads, unit_size, args.max_ram_mib, enabled=method != M_NONE)
    executor_context = ThreadPoolExecutor(max_workers=workers) if workers > 1 else nullcontext()
    if workers > 1:
        LOGGER.info(f"Parallel compression enabled: {workers} worker threads, up to {_parallel_pending(workers)} blocks in flight")
    with open(args.output,"wb") as f, executor_context as executor:
        bw=f
        header_bytes = header.pack()
        bw.write(header_bytes)
        hasher=make_hasher(hk)
        hasher_update(hasher, header_bytes, hk)
        sink = _BlockSink(bw, header, key, hasher)

        items = _collect_items(args, bool(header.flags & F_SOLID))

        # Progress setup
        file_items = [it for it in items if it[2] == ET_FILE]
        total_files = len(file_items)
        total_bytes = sum(int(getattr(st, "st_size", 0)) for _, st, _ in file_items)
        prog = Progress(total_files, total_bytes, live=bool(header.flags & F_SOLID), notify=getattr(args, "on_progress", None))
        LOGGER.info(f"Preparing to compress {total_files} files ({human_bytes(total_bytes)}). Solid={bool(args.solid)} method={args.method} lvl={args.level}")
        solid = None
        if header.flags & F_SOLID:
            LOGGER.info(f"Solid chunk size {human_bytes(unit_size)}")
            solid = _SolidStream(sink, method, args.level, unit_size, executor, _parallel_pending(workers))

        for et, name, rel, st, meta_bytes in _scan_inputs(items, args):
            st_mode = (st.st_mode & 0o7777)
            st_mtime = int(getattr(st, "st_mtime", time.time()))
            if et != ET_FILE:
                toc.entries.append(FileEntry(name, st_mode, st_mtime, 0, [], 0, et, meta_bytes))
                if et == ET_HARDLINK:
                    prog.begin_file(rel, st.st_size); prog.update(st.st_size); prog.finish_file()
                continue
            size = int(st.st_size)
            t0 = time.time()
            prog.begin_file(rel, size)
            if LOGGER.level >= VLog.LEVELS["trace"]:
                LOGGER.trace(f"cmd_create: encoding file {rel} raw={size} solid={solid is not None}")
            if solid is not None:
                LOGGER.debug(f"Streaming file {rel} ({human_bytes(size)}) into solid stream")
                entry = FileEntry(name, st_mode, st_mtime, 0, [], solid.pos, ET_FILE, meta_bytes)
                for piece in _read_pieces(rel):
                    solid.write(piece, prog.update); entry.size += len(piece)
            else:
                LOGGER.debug(f"Compressing file {rel} ({human_bytes(size)})")
                entry = FileEntry(name, st_mode, st_mtime, 0, [], 0, ET_FILE, meta_bytes)
                for block in _parallel_blocks(sink, method, args.level, _read_pieces(rel, block_size), executor, _parallel_pending(workers)):
                    entry.blocks.append(block); entry.size += block[1]; prog.update(block[1])
            if entry.size != size:
                LOGGER.warning(f"{rel} changed size while being archived ({size} -> {entry.size} bytes); stored what was read")
            toc.entries.append(entry)
            duration = time.time() - t0
            prog.finish_file()
            if LOGGER.level >= VLog.LEVELS["debug"]:
                arch_so_far = bw.tell()
                elapsed, eta, rate, ratio = prog.estimate()
                LOGGER.debug(
                    f"Done {rel} in {duration:.2f}s | "
                    f"{prog.done_files}/{prog.total_files} files, "
                    f"{human_bytes(prog.done_bytes)}/{human_bytes(prog.total_bytes)} | "
                    f"arch {human_bytes(arch_so_far)} | "
                    f"elapsed {elapsed:.1f}s | eta {('∞' if eta==float('inf') else f'{eta:.1f}s')}"
                )

        if solid is not None:
            prog.set_phase("Finalizing solid stream")
            solid.flush()
            arch_so_far = bw.tell()
            saved = max(0, prog.done_bytes - arch_so_far)
            ratio_now = (arch_so_far / prog.done_bytes) if prog.done_bytes else 0.0
            LOGGER.info(
                f"Solid stream written | {len(sink.recs)} block(s) | arch {human_bytes(arch_so_far)} | "
                f"src {human_bytes(prog.done_bytes)} | saved {human_bytes(saved)} | ratio {ratio_now:.3f}"
            )

        toc_data = toc.pack(solid=bool(header.flags & F_SOLID), block_recs=sink.recs)
        LOGGER.trace("cmd_create: writing VFA1 TOC and footer")
        if key is not None: toc_data = aead_encrypt(key, header, vx.toc_nonce_index(0), toc_data, aad=b"vfa-toc")
        toc_off = bw.tell(); bw.write(toc_data); toc_sz=len(toc_data); hasher_update(hasher, toc_data, hk)
        digest=hasher_digest(hasher, hk); write_footer(bw, toc_off, toc_sz, hk, digest)
        arch_final = bw.tell()

    elapsed, eta, rate, ratio = prog.estimate()
    prog.finish()
    saved = max(0, prog.done_bytes - arch_final)
    ratio_final = (arch_final / prog.done_bytes) if prog.done_bytes else 0.0
    LOGGER.info(
        f"Done in {elapsed:.2f}s | files {prog.done_files}/{prog.total_files} | "
        f"src {human_bytes(prog.done_bytes)} | arch {human_bytes(arch_final)} | "
        f"saved {human_bytes(saved)} | ratio {ratio_final:.3f}"
    )
    print(f"Created {args.output} with {len(toc.entries)} entry(s). Solid={bool(header.flags & F_SOLID)}")

def vfa2_filter_name(fid):
    import vfa2; return vfa2.FILTER_NAMES.get(fid, f"#{fid}")

def vfa2_coder_name(cid):
    import vfa2; return vfa2.CODER_NAMES.get(cid, f"#{cid}")

def cmd_list(args):
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("cmd_list: reading archive index")
    with vx.open_container(args.archive) as c:
        _unlock(c, args)
        if getattr(c, "format", "VFA1") == "VFA2":
            total=sum(e["size"] for e in c.entries if e["entry_type"]==ET_FILE)
            print(f"Archive: {args.archive}\nFormat: {c.summary()}\nEncrypted: {c.encrypted}")
            print("Integrity: digest sha256, chunk + header + index CRC32s")
            if c.recovery: print(f"Recovery data: {c.recovery}")
            print(f"Entries: {len(c.entries)}, Files total: {total} bytes")
            if getattr(args, "routing", False):
                rt = {r.get("chunk"): r for r in c.routing()}
                print("Chunks (filter / coder / raw -> stored / why):")
                for i, (off, raw, _crc, coder, filt) in enumerate(c.chunks):
                    r = rt.get(i, {})
                    print(f"  #{i:<5d} {str(r.get('filter', vfa2_filter_name(filt))):<14s} {vfa2_coder_name(coder):<10s} "
                          f"{raw:>12d} -> {str(r.get('stored', '?')):>12}  {str(r.get('why', '(no routing record)'))}")
            for e in c.entries:
                info = f"{len(e['extents'])} extent(s)" if e["entry_type"]==ET_FILE else "-"
                print(f"{e['size']:12d}  {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(e['mtime']))}  [{vx.ET_NAMES[e['entry_type']]}]  {e['path']}  ({info})")
            return
        h = c.header
        total=sum(e["size"] for e in c.entries if e["entry_type"]==ET_FILE)
        print(f"Archive: {args.archive}\nVersion: {h['version']}, Method: {METHOD_NAMES.get(h['default_method'])} lvl {h['default_level']}, Block: {1<<h['block_exp']}B")
        print(f"Encrypted: {c.encrypted}, Solid: {c.solid}")
        print(f"Integrity: digest {vx.HASH_NAMES.get(c.hash_kind, c.hash_kind)}, block CRC32s {'yes' if c.has_tocx else 'no (VFA 1.0 archive)'}")
        print(f"Entries: {len(c.entries)}, Files total: {total} bytes")
        for e in c.entries:
            kind = vx.ET_NAMES[e["entry_type"]]
            blocks_info = "solid" if (c.solid and e["entry_type"]==ET_FILE) else (f"{len(e['blocks'])} blocks" if e["entry_type"]==ET_FILE else "-")
            print(f"{e['size']:12d}  {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(e['mtime']))}  [{kind}]  {e['path']}  ({blocks_info})")

def cmd_test(args):
    """Exit code 0 only if the footer digest matches and every block decodes (and passes its CRC32)."""
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("cmd_test: verifying archive")
    LOGGER.info("Verifying archive footer hash and block integrity...")
    with vx.open_container(args.archive) as c:
        ok = c.verify_digest()
        print(f"Footer hash ({vx.HASH_NAMES.get(c.hash_kind, c.hash_kind)}) match: {'OK' if ok else ('FAIL' if ok is False else 'none stored')}")
        _unlock(c, args)
        try:
            st = c.test()
        except VFAError as e:
            print(f"Block check: FAIL - {e}"); _recovery_hint(args.archive); raise SystemExit(1)
        nfiles = sum(1 for e in c.entries if e["entry_type"]==ET_FILE)
        crc = ", CRC32 verified" if c.has_tocx else ", no block CRCs (VFA 1.0 archive)"
        unit = "chunks" if getattr(c, "format", "VFA1") == "VFA2" else "blocks"
        print(f"Tested {nfiles} files{' in SOLID stream' if c.solid else ''}, {st['blocks']} {unit}{crc}: OK.")
        rec_ok = _test_recovery(c) if unit == "chunks" else True
        if ok is False: _recovery_hint(args.archive)
        if ok is False or not rec_ok: raise SystemExit(1)

def _test_recovery(c) -> bool:
    """Check the recovery data of an open VFA2 archive, if it has any. An archive whose recovery data is damaged can
    still be extracted, but not every later damage repaired."""
    import vfa2, vfa2_recovery
    if not c.arc_start: return True
    with open(c.path, "rb") as f:
        s = vfa2_recovery.Survey(f, blocks=False, footer=c.buf[c.footer_pos:c.footer_pos + vfa2.FOOTER_SIZE])
    if s.lay is None:
        front = c.buf[:4] == vfa2_recovery.MAGIC; tail = vfa2_recovery.TAIL_MAGIC
        if not front and c.buf[max(0, c.stub_end - len(tail)):c.stub_end] != tail: return True      # an ordinary self-extractor
        print("Recovery data: DAMAGED, no packet of it is usable. The files are not affected." + (f" 'vfa rr {c.path}' makes it anew." if front else ""))
        return False
    if s.damaged_packets:
        print(f"Recovery data: DAMAGED, {s.damaged_packets} of {s.lay.packets} packets. The files are not affected; 'vfa r' makes it whole again.")
        return False
    print(f"Recovery data: {s.lay}: OK"); return True

def _recovery_hint(path):
    import vfa2_recovery
    if vfa2_recovery.present(path): print(f"vfa: this archive has recovery data; try: vfa r {path}", file=sys.stderr)

def cmd_extract(args):
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("cmd_extract: extracting archive")
    outdir = args.output or "."
    with vx.open_container(args.archive) as c:
        if not args.no_verify:
            if c.verify_digest() is False:
                raise VFAError("Integrity check FAILED: the archive is corrupted or was modified (--no-verify to try anyway).")
        elif not c.has_tocx:
            LOGGER.warning("This is a VFA 1.0 archive without block CRCs: with --no-verify, corruption can go undetected.")
        _unlock(c, args)

        def after(e, out_path):
            meta = None
            if e["meta"]:
                try: meta = json.loads(e["meta"].decode("utf-8"))
                except Exception: LOGGER.warning(f"Unreadable metadata for {e['path']}")
            et = e["entry_type"]
            if et == ET_DIR:
                if not WIN:
                    try: os.chmod(out_path, e["mode"] & (0o7777 if args.posixmeta else 0o777))
                    except Exception: pass
                _set_mtime(out_path, e)
            if not meta: return
            if WIN and et in (ET_DIR, ET_FILE) and isinstance(meta.get("win"), dict):
                try: win_apply_meta(out_path, meta["win"], et == ET_DIR, full=args.winmeta)
                except Exception: pass
            if LIN and args.posixmeta:
                pos = meta.get("posix", {})
                try:
                    if et == ET_SYMLINK: os.lchown(out_path, pos.get("uid",-1), pos.get("gid",-1))
                    else: os.chown(out_path, pos.get("uid",-1), pos.get("gid",-1))
                except Exception: pass
                try:
                    if args.xattrs and "xattrs" in meta:
                        apply_xattrs(out_path, {k:bytes.fromhex(v) for k,v in meta["xattrs"].items()}, follow_symlinks=False)
                    if args.acl and meta.get("acl") and et != ET_SYMLINK: setfacl_restore(meta["acl"], out_path)
                    if args.sparse and "holes" in meta and et == ET_FILE:
                        with open(out_path, "r+b") as fw:
                            for off, ln in meta["holes"]:
                                fallocate_punch_hole(fw.fileno(), off, ln)
                except Exception: pass
            LOGGER.trace(f"Restored metadata for {e['path']}")

        files, dirs = c.extract(outdir, members=args.members or None, links=LIN,
                                keep_mode_bits=(0o7777 if args.posixmeta else 0o777), after_entry=after,
                                workers=args.threads)
        LOGGER.info(f"Extracted {len(files)} file(s) to {outdir}")

def _check_append_paths(old, items, folder):
    """Refuse additions that would leave an archive `vfa x` rejects as a whole: a path that cannot be extracted
    safely, or one that is a file in one place and a directory in another. Whether two names are one path is asked of
    the volume the archive is on, as extraction asks its destination (Windows: "foo" and "FOO/a" clash)."""
    norm = vx._norm
    new = {norm(str(fp)): et for fp, _, et in items}
    for fp, _, _ in items:
        if norm(str(fp)): vx._check_rel(str(fp))           # "." is fine: extraction ignores it
    kinds = {norm(e["path"]): e["entry_type"] for e in old}; kinds.update(new); kinds.pop("", None)
    alias, _ = vx._alias_key_for(folder)
    top = vx._probe_name(folder, "paths")                  # never created: files that happen to be in folder do not matter
    key = lambda p: alias(os.path.join(top, *p.split("/")))
    files: Dict[str, List[str]] = {}
    for p, et in kinds.items():
        if et != ET_DIR: files.setdefault(key(p), []).append(p)
    seen = set()
    for p, et in kinds.items():
        parts = p.split("/"); is_new = p in new
        for i in range(1, len(parts) + (et == ET_DIR)):
            d = "/".join(parts[:i])
            if (d, is_new) in seen: continue
            seen.add((d, is_new))
            for f in files.get(key(d), ()):
                if is_new or f in new:                     # a clash the archive already had is not this append's doing
                    raise SystemExit(f"Refusing to append: {f!r} would be both a file and a directory in the archive "
                                     f"({p!r} needs {d!r} as a directory)")

def _take_place(tmp, path, before, name, nothing):
    """Put the finished file tmp in the place of path, in one step, unless path was changed since `before` (its stat)."""
    if not WIN:
        try: os.chown(tmp, before.st_uid, before.st_gid)
        except OSError: pass
    shutil.copymode(path, tmp)
    now = os.stat(path)
    if (now.st_size, now.st_mtime_ns) != (before.st_size, before.st_mtime_ns):
        raise SystemExit(f"{name} was changed by another program in the meantime; {nothing}")
    try: os.replace(tmp, path)
    except PermissionError as e:
        raise SystemExit(f"Cannot replace {name} (is it open in another program?); {nothing}: {e}")

def cmd_repair(args):
    """Write a repaired copy of a damaged archive. The damaged file itself is never changed."""
    import vfa2_recovery, tempfile
    path = args.archive; root, ext = os.path.splitext(path); out = args.output or f"{root}.repaired{ext}"
    if os.path.lexists(out): raise SystemExit(f"{out} exists already; choose another name with -o")
    fd, tmp = tempfile.mkstemp(prefix=os.path.basename(out) + ".", suffix=".tmp", dir=os.path.dirname(os.path.abspath(out)))
    try:
        with os.fdopen(fd, "w+b") as f:
            rep = vfa2_recovery.repair(path, f, tmp)
            f.flush(); os.fsync(f.fileno())
        if os.path.getsize(tmp): shutil.copymode(path, tmp); os.rename(tmp, out)
    finally:
        try: os.remove(tmp)
        except OSError: pass
    lay = rep["layout"]
    if not os.path.exists(out): print(f"No damage found in {path}; nothing was written. Recovery data: {lay}")
    else:
        print(f"Repaired {path}: {rep['blocks']} of {lay.blocks} blocks and {rep['packets']} of {lay.packets} recovery packets were damaged.\n"
              f"The archive in {out} matches its SHA-256 digest.")
    if rep["program"]: print("Only the archive was checked: recovery data does not cover the program in front of it.")
    if rep["cookie"]: print("The last 88 bytes of the file do not match the program in front of it: one of them is damaged, and it may not start. Build it again from the archive.")
    if rep["manifest"]: print("The installer's own settings (its manifest), which recovery data does not cover either, are damaged. Build the installer again from the archive.")

def cmd_recovery(args):
    """Add recovery data to an existing VFA2 archive, replace it, or remove it (0). The archive itself stays the same."""
    import vfa2, tempfile
    path = os.path.realpath(args.archive); before = os.stat(path); folder = os.path.dirname(path)
    if not os.access(path, os.W_OK): raise SystemExit(f"{args.archive} is read-only")
    with vx.open_container(path) as c:
        if getattr(c, "format", "VFA1") != "VFA2": raise SystemExit("Recovery data needs a VFA2 archive (vfa c --format vfa2)")
        damaged = c.buf[:4] == vfa2.vfa2_recovery.MAGIC     # recovery data, though its last packet is not intact: it is made anew
        if c.footer_pos + vfa2.FOOTER_SIZE != c.size or c.manifest or (c.stub_end and not damaged):
            raise SystemExit("Recovery data can be added to a plain .vfa, not to an SFX/SFI executable: add it first, then pack")
        if not c.arc_start and not args.percent: print(f"{args.archive} has no recovery data"); return
        if c.verify_digest() is False: raise VFAError("Integrity check FAILED: the archive is corrupted or was modified; nothing was changed")
        size = c.size - c.arc_start; need = size + size * args.percent // 100; free = shutil.disk_usage(folder).free
        if free < need: raise SystemExit(f"Not enough free space in {folder}: a new copy of the archive is written first ({human_bytes(need)}; {human_bytes(free)} free)")
        fd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + ".", suffix=".tmp", dir=folder)
        try:
            with os.fdopen(fd, "w+b") as f:
                pos = c.arc_start
                while pos < c.size: n = min(1 << 22, c.size - pos); f.write(c.buf[pos:pos + n]); pos += n
                if args.percent: _add_recovery(f, args.percent)
                f.flush(); os.fsync(f.fileno())
            c.close()
            _take_place(tmp, path, before, args.archive, "nothing was changed")
        except BaseException:
            try: os.remove(tmp)
            except OSError: pass
            raise
    if not args.percent: print(f"Removed the recovery data from {args.archive}")

def cmd_append_v2(c, args):
    """Append to a VFA2 archive. The result is written next to the archive and then takes its place in one step, so
    an append that fails or is interrupted leaves the original as it was. Needs free space for a second copy."""
    import vfa2, tempfile
    vfa2.set_logger(LOGGER)
    if c.stub_end != 0 or c.manifest or c.footer_pos + vfa2.FOOTER_SIZE != c.size:
        with open(args.archive, "rb") as f: head = f.read(4)
        if head == vfa2.vfa2_recovery.MAGIC:
            raise SystemExit("This archive's recovery data is damaged. Repair it first: vfa r " + args.archive)
        raise SystemExit("Append works on a plain .vfa, not on an SFX/SFI executable")
    if _wants_password(args) and not c.encrypted:
        raise SystemExit("This archive is not encrypted, and append cannot encrypt it: the new files would be readable "
                         "without a password. Leave the password out, or create a new archive.")
    path = os.path.realpath(args.archive)                 # through a symlink: replace the archive, not the link
    if not os.access(path, os.W_OK): raise SystemExit(f"{args.archive} is read-only")
    before = os.stat(path)
    settings = _v2_settings(args)
    percent = args.recovery if args.recovery is not None else c.recovery.percent if c.recovery else 0     # kept unless told otherwise
    _unlock(c, args)
    items = []
    for it in _collect_items(args, args.solid):
        if it[2] == ET_FILE and os.path.samestat(it[1], before):
            LOGGER.warning(f"Skipping {it[0]}: it is the archive being appended to"); continue
        items.append(it)
    if not items: raise SystemExit("Nothing to append")
    folder = os.path.dirname(path)
    _check_append_paths(c.entries, items, folder)
    free = shutil.disk_usage(folder).free
    if free < c.size + c.size * percent // 100:
        raise SystemExit(f"Not enough free space in {folder}: append writes a new copy of the archive first "
                         f"({human_bytes(c.size)} plus the new files; {human_bytes(free)} free)")
    old_entries = len(c.entries); old_chunks = len(c.chunks)
    fd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + ".", suffix=".tmp", dir=folder)
    try:
        with os.fdopen(fd, "w+b") as f:
            w = _v2_write(f, items, args, settings, base=c)
            if percent: _add_recovery(f, percent)
            f.flush(); os.fsync(f.fileno())
        c.close()                                         # Windows cannot replace a file that is open
        _take_place(tmp, path, before, args.archive, "nothing was appended")
    except BaseException:
        try: os.remove(tmp)
        except OSError: pass
        raise
    added = len(w.entries) - w.n_base; replaced = old_entries - w.n_base
    print(f"Appended {added} entry(s) to {args.archive} (VFA2)"
          + (f", replacing {replaced}" if replaced else "")
          + f"; {len(w.chunks) - old_chunks} new chunk(s), {len(w.entries)} entry(s) in total.")

# append options that only VFA2 has, with their defaults: append to a VFA1 archive refuses them
V2_APPEND_ONLY = {"recovery": None, "filter": "auto", "stl": "auto", "obj": "auto", "3mf": "auto", "ply": "auto", "fbx": "auto", "glb": "auto", "chunk_exp": 26, "no_dedup": False, "solid": False, "solid_by": "none", "threads": 0,
                  "max_ram_mib": 0, "winmeta": False, "posixmeta": False, "xattrs": False, "acl": False,
                  "selinux": False, "sparse": False}

def cmd_append(args):
    """Append files. Non-solid: new blocks per file. Solid: the new files continue the solid stream in new
    blocks (existing blocks are never rewritten). The archive is upgraded to VFA 1.1 (block table, SHA-256)."""
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("cmd_append: appending to archive")
    with vx.open_container(args.archive) as c:
        if getattr(c, "format", "VFA1") == "VFA2":
            if args.level is None: args.level = 5
            return cmd_append_v2(c, args)
        given = [k for k, d in V2_APPEND_ONLY.items() if getattr(args, k) != d]
        if given: raise SystemExit(f"--{given[0].replace('_', '-')}: append to a VFA1 archive does not have this option")
        if args.method and args.method not in NAME_TO_METHOD:
            raise SystemExit(f"--method {args.method} is a VFA2 coder; this is a VFA1 archive")
        if c.arc_start != 0: raise SystemExit("Append works on a plain .vfa, not on an SFX/SFI executable")
        if c.verify_digest() is False: raise SystemExit("Refusing to append: archive integrity check FAILED")
        _unlock(c, args)
        h = c.header
        header = HeaderV1(h["version"], h["flags"], h["default_method"], h["default_level"], h["block_exp"],
                          h["threads"], h["ram_mib"], h["kdf_id"], h["kdf_t"], h["kdf_m"], h["kdf_p"],
                          h["salt"], h["aead_id"], h["nonce_prefix"], h["reserved"])
        if c.solid and any(b.usz is None for b in c.blocks):   # VFA 1.0 solid: learn block sizes once
            LOGGER.info("Upgrading block table (decoding existing solid blocks once)...")
            pos = 0
            for i, b in enumerate(c.blocks):
                d = c.block_data(i, limit=c.stream_len - pos); b.usz = len(d); b.crc = vx.crc32(d); pos += len(d)
        recs = [(b.off, b.csz, b.usz if b.usz is not None else 0, b.method, b.crc) for b in c.blocks]
        toc = TOC([FileEntry(e["path"], e["mode"], e["mtime"], e["size"], list(e["blocks"]), e["start_off"],
                             e["entry_type"], e["meta"] or None) for e in c.entries])
        key, toc_offset, solid = c.key, c.toc_off, c.solid
        stream_len = c.stream_len if solid else 0
        with open(args.archive, "rb") as f:
            f.seek(toc_offset); old_tail = f.read()          # old TOC + footer, restored if anything fails

    if solid:
        if args.method and NAME_TO_METHOD[args.method] != header.default_method:
            raise SystemExit("Solid archives keep one method; --method must match the archive's method")
        method = header.default_method
    else:
        method = header.default_method if (not args.method) else NAME_TO_METHOD[args.method]
    level = header.default_level if (args.level is None) else args.level
    block_size = 1<<header.block_exp
    header.flags |= F_TOCX
    if key is not None:   # a rewritten TOC must never reuse the old TOC's nonce
        gen = struct.unpack("<I", header.reserved[:4])[0] + 1
        header.reserved = struct.pack("<I", gen) + header.reserved[4:]

    items = list(iter_tree(args.inputs))
    file_items = [it for it in items if it[2] == ET_FILE]
    prog = Progress(len(file_items), sum(int(getattr(st, "st_size", 0)) for _, st, _ in file_items))
    LOGGER.info(f"Appending {prog.total_files} files ({human_bytes(prog.total_bytes)})...")

    with open(args.archive, "r+b") as f:
        try:
            f.seek(toc_offset); f.truncate()
            sink = _BlockSink(f, header, key, None, index=len(recs), recs=recs)
            ss = _SolidStream(sink, method, level, 1 << DEFAULT_SOLID_CHUNK_EXP) if solid else None
            if ss: ss.pos = stream_len
            for fp, st, et in items:
                if et!=ET_FILE:
                    LOGGER.trace(f"Skipping non-file during append: {fp}")
                    continue
                rel = str(fp); t0 = time.time()
                entry=FileEntry(rel, st.st_mode & 0o7777, int(getattr(st,"st_mtime", time.time())), 0, [],
                                ss.pos if ss else 0, ET_FILE)
                for chunk in _read_pieces(rel, (1 << 20) if ss else block_size):
                    if ss: ss.write(chunk)
                    else: entry.blocks.append(sink.put(method, level, chunk))
                    entry.size += len(chunk)
                toc.entries.append(entry)
                prog.add_file(entry.size, time.time() - t0)
            if ss: ss.flush()
            f.seek(0); f.write(header.pack())
            f.seek(0, os.SEEK_END)
            toc_data = toc.pack(solid=solid, block_recs=sink.recs)
            if key is not None:
                toc_data = aead_encrypt(key, header, vx.toc_nonce_index(struct.unpack("<I", header.reserved[:4])[0]), toc_data, aad=b"vfa-toc")
            toc_new_off=f.tell(); f.write(toc_data)
            hk = default_hash_kind()
            digest=_recompute_hash_until(f, f.tell(), hk)
            f.seek(0, os.SEEK_END)
            write_footer(f, toc_new_off, len(toc_data), hk, digest)
        except BaseException:
            LOGGER.error("Append failed; restoring the original archive")
            f.seek(0); f.write(HeaderV1(h["version"], h["flags"], h["default_method"], h["default_level"], h["block_exp"],
                          h["threads"], h["ram_mib"], h["kdf_id"], h["kdf_t"], h["kdf_m"], h["kdf_p"],
                          h["salt"], h["aead_id"], h["nonce_prefix"], h["reserved"]).pack())
            f.seek(toc_offset); f.truncate(); f.write(old_tail)
            raise
        arch_final = f.tell()
    LOGGER.info(f"Append done | files {prog.done_files} | added {human_bytes(prog.done_bytes)} | archive now {human_bytes(arch_final)}")

# ---------- CLI ----------
def build_argparser():
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("build_argparser: building command-line parser")
    from vfa_version import __version__, version_text, route_output
    ap = argparse.ArgumentParser(
        prog="vfa", description=f"VulpFin Archive (.vfa) {__version__}"
    )
    route_output(ap, "VFA")
    ap.add_argument("-V", "--version", action="version", version=version_text("vfa"))
    sub = ap.add_subparsers(dest="cmd", required=True)

    # options shared by create and append
    def add_v2_options(sp):
        sp.add_argument("--no-dedup", action="store_true", dest="no_dedup",
                          help="VFA2: do not deduplicate repeated content across chunks")
        sp.add_argument("--filter", default="auto",
                          help="VFA2: filter per chunk: auto (default; classifier, reasons kept in the index) | none | delta:N | "
                               "shuffle:K | bitshuffle:K | bcj-x86 | bcj-arm64")
        sp.add_argument("--stl", choices=["auto", "on", "off"], default="auto",
                          help="VFA2: compress binary STL models with vulp-stl, about half the size of the other coders, unpacking "
                               "at about 10 MB/s; VFA versions without vulp-stl cannot unpack them. auto (default): only with --method cm")
        sp.add_argument("--obj", choices=["auto", "on", "off"], default="auto",
                          help="VFA2: compress OBJ models (.obj, up to 64 MiB or the chunk size) with vulp-obj, less than half the size of "
                               "vulp-lz, unpacking at about 10 MB/s; VFA versions without vulp-obj cannot unpack them. auto (default): "
                               "only with --method cm")
        sp.add_argument("--3mf", choices=["auto", "on", "off"], default="auto",
                          help="VFA2: unpack the ZIP inside 3MF models (.3mf, up to 64 MiB or the chunk size) and compress them with vulp-3mf, "
                               "less than half the size of the other coders; unpacking gives back the same file byte for byte. VFA versions "
                               "without vulp-3mf cannot unpack them. auto (default): only with --method cm")
        sp.add_argument("--ply", choices=["auto", "on", "off"], default="auto",
                          help="VFA2: compress binary PLY models (.ply, up to 64 MiB or the chunk size) with vulp-mesh, less than half the "
                               "size of vulp-lz for meshes (point clouds gain less), unpacking at about 6 MB/s; VFA versions without vulp-mesh "
                               "cannot unpack them. auto (default): only with --method cm")
        sp.add_argument("--fbx", choices=["auto", "on", "off"], default="auto",
                          help="VFA2: unpack the arrays inside binary FBX models (.fbx, up to 64 MiB or the chunk size) and compress them with "
                               "vulp-scene, about 40%% smaller than vulp-lz; unpacking runs at about 4 MB/s and gives back the same file byte for "
                               "byte. VFA versions without vulp-scene cannot unpack them. auto (default): only with --method cm")
        sp.add_argument("--glb", choices=["auto", "on", "off"], default="auto",
                          help="VFA2: compress the meshes and animations inside GLB models (.glb and .vrm, up to 64 MiB or the chunk size) with "
                               "vulp-scene, about 40%% smaller than vulp-lz if the model has few pictures inside (pictures do not get smaller); "
                               "unpacking runs at about 5 MB/s. VFA versions that do not know this cannot unpack them. auto (default): only with --method cm")
        sp.add_argument("--chunk-exp", type=int, default=26, dest="chunk_exp",
                          help="VFA2: chunk size as power of two (default 2^26 = 64 MiB, max 2^30)")
        sp.add_argument("--recovery", type=_percent, metavar="PERCENT", default=None,
                          help="VFA2: add recovery data of this size (1-100 percent of the archive; 5 is usual), so that 'vfa r' can "
                               "repair damage. Default: none; when appending: as the archive has it, and 0 removes it")
    def add_meta_options(sp):
        # Windows / POSIX meta
        sp.add_argument(
            "--winmeta",
            action="store_true",
            help="Windows: store attributes/ACL/ADS/timestamps",
        )
        sp.add_argument(
            "--posixmeta",
            action="store_true",
            help="Linux/Unix: store uid/gid/mode/atime/mtime/ctime (+links)",
        )
        sp.add_argument(
            "--xattrs", action="store_true", help="Store extended attributes (xattrs)"
        )
        sp.add_argument(
            "--acl", action="store_true", help="Store POSIX ACLs via getfacl/setfacl"
        )
        sp.add_argument(
            "--selinux", action="store_true", help="Store SELinux context (if present)"
        )
        sp.add_argument(
            "--sparse",
            action="store_true",
            help="Detect & restore sparse holes (Linux only)",
        )

    # --- Create ---
    ap_c = sub.add_parser("c", help="Create archive")
    ap_c.add_argument("output", help="Archive filename to create (.vfa)")
    ap_c.add_argument("inputs", nargs="+", help="Input files/folders to include")
    ap_c.add_argument(
        "--method",
        default=None,
        choices=list(NAME_TO_METHOD.keys()) + ["stored", "tans", "lz", "cm"],
        help="Compression method, default zstd (VFA1) / lz (VFA2: lz, cm, tans or stored/none; --level 0-9 for lz; "
             "cm = maximum compression, decodes ~100x slower than lz, used per chunk only where it wins)",
    )
    ap_c.add_argument("--format", choices=["vfa1", "vfa2"], default="vfa1",
                      help="Container format (default vfa1; vfa2 is the new chunked format, see VFA2.md)")
    add_v2_options(ap_c)
    ap_c.add_argument("--checkpoint", action="store_true",
                      help="VFA2: save finished chunks next to the archive while packing. If it is interrupted, run the same command "
                           "again to continue. Files are read again from the start, and changed ones are packed as they are then")
    ap_c.add_argument(
        "--level",
        type=int,
        default=5,
        help="Method specific compression level, default 5",
    )
    ap_c.add_argument(
        "--block-exp",
        type=int,
        default=22,
        dest="block_exp",
        help="Block size as power-of-two exponent (default 2^22=4MiB)",
    )
    ap_c.add_argument("--threads", type=int, default=0, help="Worker threads (0=auto)")
    ap_c.add_argument(
        "--max-ram-mib", type=int, default=0, help="Compression worker RAM budget (MiB, 0=auto/1 GiB)"
    )
    ap_c.add_argument(
        "--password",
        action="store_true",
        help="Enable password prompt (encrypt archive)",
    )
    # Solid options
    ap_c.add_argument("--solid", action="store_true", help="Solid mode (single stream)")
    ap_c.add_argument(
        "--solid-chunk-exp",
        type=int,
        default=None,
        help=f"Split solid stream into chunks of 2^N bytes (uncompressed; default 2^{DEFAULT_SOLID_CHUNK_EXP}=64MiB, max 2^{MAX_BLOCK_EXP})",
    )
    ap_c.add_argument(
        "--solid-by",
        choices=["none", "ext"],
        default="none",
        help="Order solid stream by grouping (ext groups similar files together)",
    )
    add_meta_options(ap_c)
    # KDF tuning
    ap_c.add_argument(
        "--kdf-time", type=int, default=3, help="Argon2id: time cost (iterations)"
    )
    ap_c.add_argument(
        "--kdf-mem-kib",
        type=int,
        default=256 * 1024,
        help="Argon2id: memory cost (KiB)",
    )
    ap_c.add_argument("--kdf-parallel", type=int, default=4, help="Argon2id: parallelism")
    ap_c.add_argument("--scrypt-n", type=int, default=1 << 15, help="scrypt: N parameter")
    ap_c.add_argument("--scrypt-r", type=int, default=8, help="scrypt: R parameter")
    ap_c.add_argument("--scrypt-p", type=int, default=1, help="scrypt: P parameter")

    # --- Append ---
    ap_a = sub.add_parser("a", help="Append files to archive (VFA2: an added path replaces the archive's entry of that path)")
    ap_a.add_argument("archive")
    ap_a.add_argument("inputs", nargs="+")
    ap_a.add_argument(
        "--method",
        default=None,
        choices=list(NAME_TO_METHOD.keys()) + ["stored", "tans", "lz", "cm"],
        help="Override compression method (VFA2: lz by default, whatever the archive used so far)",
    )
    ap_a.add_argument(
        "--level", type=int, default=None, help="Override compression level"
    )
    add_v2_options(ap_a)
    ap_a.add_argument("--solid", action="store_true", help="VFA2: pack the added files together into shared chunks")
    ap_a.add_argument("--solid-by", choices=["none", "ext"], default="none", help="VFA2: order the added files (with --solid)")
    ap_a.add_argument("--threads", type=int, default=0, help="VFA2: worker threads (0=auto)")
    ap_a.add_argument("--max-ram-mib", type=int, default=0, help="VFA2: compression worker RAM budget (MiB, 0=auto/1 GiB)")
    add_meta_options(ap_a)
    ap_a.add_argument(
        "--password", action="store_true", help="Prompt for password if encrypted"
    )

    # --- List ---
    ap_l = sub.add_parser("l", help="List archive")
    ap_l.add_argument("archive")
    ap_l.add_argument("--routing", action="store_true", help="VFA2: show each chunk's filter/coder and why it was chosen")
    ap_l.add_argument(
        "--password", action="store_true", help="Prompt for password if encrypted"
    )

    # --- Repair, recovery data ---
    ap_r = sub.add_parser("r", help="Repair a damaged archive that has recovery data (VFA2)")
    ap_r.add_argument("archive")
    ap_r.add_argument("-o", "--output", default=None, help="Repaired copy to write (default: NAME.repaired.vfa); the damaged file is kept")
    ap_rr = sub.add_parser("rr", help="Add recovery data to an existing VFA2 archive, or change or remove it")
    ap_rr.add_argument("archive")
    ap_rr.add_argument("percent", type=_percent, nargs="?", default=5, help="Size in percent of the archive, 1-100 (default 5); 0 removes it")

    # --- Test ---
    ap_t = sub.add_parser("t", help="Test archive")
    ap_t.add_argument("archive")
    ap_t.add_argument(
        "--password", action="store_true", help="Prompt for password if encrypted"
    )

    # --- Extract ---
    ap_x = sub.add_parser("x", help="Extract archive")
    ap_x.add_argument("archive")
    ap_x.add_argument(
        "-o", "--output", default=".", help="Output directory (default: current)"
    )
    ap_x.add_argument(
        "--password", action="store_true", help="Prompt for password if encrypted"
    )
    ap_x.add_argument(
        "--threads", type=int, default=0,
        help="Extraction decoder threads (0=automatic, 1=single-threaded; default: 0)"
    )
    ap_x.add_argument("members", nargs="*", help="Only extract these archive paths (a directory selects everything below it)")
    ap_x.add_argument("--no-verify", action="store_true", help="Skip the whole-archive digest check (blocks are still size/CRC checked)")
    ap_x.add_argument("--winmeta", action="store_true", help="Windows: also restore owner/ACL (SDDL) and alternate data streams")
    ap_x.add_argument("--posixmeta", action="store_true", help="Linux/Unix: restore uid/gid and setuid/setgid/sticky bits")
    ap_x.add_argument("--xattrs", action="store_true", help="Restore extended attributes (with --posixmeta)")
    ap_x.add_argument("--acl", action="store_true", help="Restore POSIX ACLs (with --posixmeta)")
    ap_x.add_argument("--sparse", action="store_true", help="Re-punch sparse holes (with --posixmeta, Linux)")

    # Logging + non-interactive password flags for all subcommands
    for sp in (ap_c, ap_a, ap_l, ap_t, ap_x, ap_r, ap_rr):
        sp.add_argument("--password-env", metavar="VAR", help="Read the password from environment variable VAR (implies --password)")
        sp.add_argument("--password-file", metavar="FILE", help="Read the password from FILE, trailing newline stripped (implies --password)")
        sp.add_argument("--log-level",
            choices=["quiet","error","warning","info","debug","trace"],
            default="warning",
            help="Logging verbosity (default: warning)")
        sp.add_argument("-v","--verbose", action="store_true",
            help="Shortcut for --log-level info")
    return ap


DAMAGE = re.compile(r"corrupt|damaged|integrity|CRC32|magic|truncated|too small", re.I)     # errors that recovery data may help with

def main(argv=None):
    # set global logger
    global LOGGER
    if LOGGER.level >= VLog.LEVELS["trace"]: LOGGER.trace("main: starting VFA command")
    for stream in (sys.stdout, sys.stderr):    # a legacy console code page must not crash `vfa l` on a Unicode name
        try: stream.reconfigure(errors="backslashreplace")
        except Exception: pass
    ap=build_argparser()
    if not (sys.argv[1:] if argv is None else argv):    # bare `vfa`: what this is and how to use it, not an error
        ap.print_help(); return
    args, extra = ap.parse_known_args(argv)
    # `vfa x a.vfa -o out some/member` - argparse cannot put positionals after options on its own
    if extra and args.cmd == "x" and not any(x.startswith("-") for x in extra): args.members += extra
    elif extra: ap.error("unrecognized arguments: " + " ".join(extra))
    # verbose alias
    if getattr(args, "verbose", False) and getattr(args, "log_level", None) == "warning":
        args.log_level = "info"
    LOGGER = VLog(getattr(args, "log_level", "warning"))
    vx.set_logger(vx.VLog(getattr(args, "log_level", "warning")))

    try:
        if args.cmd=="c": cmd_create(args)
        elif args.cmd=="a": cmd_append(args)
        elif args.cmd=="l": cmd_list(args)
        elif args.cmd=="t": cmd_test(args)
        elif args.cmd=="x": cmd_extract(args)
        elif args.cmd=="r": cmd_repair(args)
        elif args.cmd=="rr": cmd_recovery(args)
        else: ap.print_help()
    except VFAError as e:
        print(f"vfa: error: {e}", file=sys.stderr)
        if args.cmd in ("x", "t", "l", "a") and e.code != 5 and DAMAGE.search(str(e)): _recovery_hint(args.archive)
        raise SystemExit(e.code or 1)

if __name__=="__main__": main()
