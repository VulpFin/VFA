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
#
#!/usr/bin/env python3
"""
vfa2 - the VFA2 container (see VFA2.md): a streaming writer and a random-access reader.

    [header][chunk frame]*[index frame][footer]

Every chunk frame is independently decodable and names the filter and coder that produced it; the index at the
end maps files to extents (chunk, offset, length). Readers refuse - by name - any version, feature bit, frame
flag, coder, filter, entry type or critical index record they do not know.

Coders: 0 stored, 1 vulp-tans (M3), 2 vulp-cm (M5), 3 vulp-lz (M4), 4 vulp-stl (binary STL meshes), 5 vulp-obj (OBJ meshes), 6 vulp-3mf (3MF models). Filters: 0 none, 1 delta, 2 shuffle, 3 bcj-x86, 4 bcj-arm64,
6 segmented (M3). The writer also deduplicates content-defined segments across chunks (M4). The codecs are
the C extension _vulp (vulp/vulp.c, built by build_vulp.py); without it, decoding falls back to the pure-Python
reference vulp_ref.py (slow, same results). The writer picks a filter per chunk with an integer cost estimate over a
sample and records why in the index (ROUTING record). Standard library only otherwise, plus 'cryptography' for
encrypted archives (exactly what VFA1 needs).
"""
import bisect, collections, hashlib, io, itertools, json, os, re, shutil, struct, threading, time, zlib
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Tuple

import vfa_extract as vx
import vfa2_recovery
from vfa_extract import VFAError, ET_FILE, ET_DIR, ET_SYMLINK, ET_HARDLINK, ET_NAMES

# vfa.py supplies its VLog instance when the CLI selects --format vfa2.  Keeping
# this bridge optional leaves Writer2 useful as a standalone library component.
_LOGGER = None

def set_logger(logger):
    """Use the CLI logger for VFA2 trace messages when one is available."""
    global _LOGGER
    _LOGGER = logger

def _trace(message:str):
    if _LOGGER is not None:
        _LOGGER.trace(message)

# ---------------------------------------------------------------- constants (VFA2.md is normative)

MAGIC = b"VFA2"
END_MAGIC = b"/VFA2"
SPEC_VERSION = 10           # the VFA2.md revision this code writes (2 = M3: tANS + filters, 3 = M4: vulp-lz + dedup,
                            # 4 = M5: vulp-cm, 5: vulp-stl, 6: vulp-obj, 7: vulp-3mf, 8: vulp-mesh, 9: vulp-scene,
                            # 10: GLB in vulp-scene)
READER_VERSION = 1          # archives whose min_reader_version is above this are refused

HDR = struct.Struct("<4sHHHIIBBBBII16s")      # magic, header_size, spec_version, min_reader, required, optional,
                                              # kdf_id, aead_id, kdf_p, reserved, kdf_t, kdf_m, salt
HEADER_SIZE = HDR.size + 4                    # + u32 header CRC32 = 50
MAX_HEADER_SIZE = 4096

RF_ENCRYPTED = 1 << 0                         # required feature bits: unknown bit -> refuse
KNOWN_REQUIRED = RF_ENCRYPTED
KNOWN_OPTIONAL = 0                            # optional feature bits: unknown bit -> ignore

FRAME = struct.Struct("<4sBBBBHQII")         # magic, coder, filter, flags, reserved, params_len, raw_size, payload_size, raw_crc
FRAME_SIZE = FRAME.size + 4                   # + u32 frame-header CRC32 = 30
CHUNK_MAGIC = b"VCK2"
INDEX_MAGIC = b"VIX2"
FF_ENCRYPTED = 1 << 0                         # a 12-byte nonce follows the frame header
KNOWN_FRAME_FLAGS = FF_ENCRYPTED
NONCE_LEN = 12
MAX_CHUNK = 1 << 30                           # raw_size limit for any chunk (reader refuses larger)
MAX_INDEX = 1 << 31
CACHE_CHUNKS = 2                              # reader: decoded chunks kept (each <= MAX_CHUNK; 64 MiB by default)

FOOT = struct.Struct("<QQQB32s")              # index_offset, index_frame_len, archive_len, digest_kind, digest
FOOTER_SIZE = FOOT.size + 4 + len(END_MAGIC)  # + u32 footer CRC32 + "/VFA2" = 66
DIGEST_SHA256 = 1

INDEX_TAG = b"VID2"
IX_CHUNK = struct.Struct("<QQIBB")            # frame_offset, raw_size, raw_crc, coder, filter
IX_EXTENT = struct.Struct("<IQQ")             # chunk, offset, length
XR_CRITICAL = 1                               # index extension record flag
XR_ROUTING = 1                                # (optional) why each chunk got its filter/coder - written from M3 on

KDF_NONE, KDF_ARGON2ID, KDF_SCRYPT = 0, 1, 2
AEAD_NONE, AEAD_AESGCM = 0, 1

def crc32(b) -> int:
    return zlib.crc32(b) & 0xFFFFFFFF

# ---------------------------------------------------------------- filters and coders

class Codec:
    """A filter or coder. encode(raw, level) -> (params, data); decode(params, data, raw_size) -> raw.
    decode must return exactly raw_size bytes or raise VFAError, and must never read outside its inputs."""
    def __init__(self, cid, name, encode=None, decode=None):
        self.id, self.name, self.encode, self.decode = cid, name, encode, decode

NATIVE_API = 11                              # vulp.h VULP_VERSION this code needs (2: vulp-lz, cdc; 3: optimal parser;
                                             # 4: vulp-cm; 5: vulp-stl; 6: vulp-obj; 7: vulp-3mf; 8: recovery data;
                                             # 9: vulp-mesh; 10: vulp-scene; 11: unit quaternions)
NATIVE_PROBLEM = ""                          # why the C extension is not used, if it is not
try:
    import _vulp as _native                  # C codec core (build_vulp.py)
    if getattr(_native, "VERSION", 0) < NATIVE_API or not all(hasattr(_native, f) for f in ("lz_encode", "lz_decode", "cdc", "cm_encode", "cm_decode",
                                                                                           "stl_probe", "stl_encode", "stl_decode", "obj_encode", "obj_decode",
                                                                                           "deflate", "deflate_find", "mesh_encode", "mesh_decode", "rs_apply")):
        # a module built from older sources (e.g. left over from M3): never call into it half-way
        NATIVE_PROBLEM = (f"the _vulp extension at {getattr(_native, '__file__', '?')} is out of date (API "
                          f"{getattr(_native, 'VERSION', 0)}, need {NATIVE_API}); rebuild it with: python build_vulp.py")
        raise ImportError(NATIVE_PROBLEM)
    NATIVE = True
except ImportError:                          # pure-Python reference: identical output, ~100x slower
    import vulp_ref as _native
    NATIVE = False
    NATIVE_PROBLEM = NATIVE_PROBLEM or "the _vulp C extension is not built; build it with: python build_vulp.py"

def _vulp_call(fn, *a):
    try: return fn(*a)
    except ValueError as e: raise VFAError(str(e))

def _stored_encode(raw, level=0):
    return b"", bytes(raw)

def _stored_decode(params, data, raw_size):
    if params: raise VFAError("stored coder takes no parameters")
    if len(data) != raw_size: raise VFAError(f"stored chunk holds {len(data)} bytes, header says {raw_size}")
    return data

def _tans_encode(raw, level=0):
    return b"", _native.tans_encode(raw)

def _tans_decode(params, data, raw_size):
    if params: raise VFAError("vulp-tans takes no parameters")
    return _vulp_call(_native.tans_decode, data, raw_size)

def _lz_encode(raw, level=6):
    """None when vulp-lz would not make the data smaller (the writer then stores the chunk)."""
    if not NATIVE: raise VFAError(f"vulp-lz encoding needs the C codec: {NATIVE_PROBLEM}")
    out = _native.lz_encode(raw, max(0, min(9, int(level))))
    return b"", out

def _lz_decode(params, data, raw_size):
    if params: raise VFAError("vulp-lz takes no parameters")
    return _vulp_call(_native.lz_decode, data, raw_size)

CM_MODEL = 1                                 # vulp-cm params: u8 model (1), u8 table bits (16..24)
CM_MINBITS, CM_MAXBITS = 16, 24
CM_MIN_GAIN_PCT = 1                          # --method cm keeps vulp-cm only if it writes >= 1% less than vulp-lz:
                                             # below that, ~100x slower extraction is not worth it

def cm_bits(level) -> int:
    """--level -> vulp-cm table bits. Encoder and decoder each need about 13 * 2^bits bytes: 20 -> 14 MiB,
    22 -> 55 MiB (the default, levels 4-6), 24 -> 220 MiB."""
    level = int(level)
    return 20 if level <= 3 else 22 if level <= 6 else 24

def cm_model_bytes(tbits: int = CM_MAXBITS) -> int:
    """Memory one vulp-cm encoder or decoder allocates (vulp_cm.c: nine 2^bits context tables, the 4-byte match
    table and the two APMs). Thread pools add it per worker."""
    return (13 << tbits) + (256 + 65536) * 33 * 2

def _cm_encode(raw, level=5):
    """None when vulp-cm would not make the data smaller."""
    if not NATIVE: raise VFAError(f"vulp-cm encoding needs the C codec: {NATIVE_PROBLEM}")
    bits = cm_bits(level)
    return bytes((CM_MODEL, bits)), _native.cm_encode(raw, bits)

def _cm_decode(params, data, raw_size):
    if len(params) != 2: raise VFAError(f"vulp-cm parameters must be 2 bytes, not {len(params)}")
    if params[0] != CM_MODEL:
        raise VFAError(f"vulp-cm model {params[0]} is not implemented by this reader (VFA2 spec {SPEC_VERSION}). "
                       "Use a newer VFA.")
    if not CM_MINBITS <= params[1] <= CM_MAXBITS: raise VFAError(f"vulp-cm table bits {params[1]} out of range")
    return _vulp_call(_native.cm_decode, data, raw_size, params[1])

# vulp-stl params: model (1), decimals (0..5), plain bytes before the triangles, number of 50-byte triangles
STL_PARAMS = struct.Struct("<BBBI")
STL_MODEL, STL_MAXDEC, STL_MAXRAW = 1, 5, 1 << 28
STL_HEADER, STL_RECORD = 84, 50              # file header (80 bytes + u32 triangle count), one triangle
STL_MIN, STL_CHUNK = 1 << 12, 1 << 26        # writer: smallest STL file worth its own chunk, largest STL chunk
STL_MIN_GAIN_PCT = 1                         # writer: keep vulp-stl only if it writes >= 1% less than vulp-lz

def stl_model_bytes(raw_size: int) -> int:
    """The most memory one vulp-stl encoder or decoder can use for a chunk of raw_size bytes: 64 MiB of tables, then
    the vertices and open edges. Triangles that share nothing need 3 of each; both arrays double as they grow, at 28
    bytes a vertex (with the encoder's lookup) and 40 an edge, plus the old edge array while it is being copied."""
    slots = max(1024, 1 << (3 * (raw_size // STL_RECORD)).bit_length())
    return (64 << 20) + 88 * slots

def stl_triangles(head, size: int) -> int:
    """Triangles in a binary STL file of `size` bytes that starts with head, else 0. The count in the header must
    match the size; up to 4 KiB of leftover bytes are allowed."""
    if len(head) < STL_HEADER: return 0
    n, = struct.unpack_from("<I", head, 80); end = STL_HEADER + STL_RECORD * n
    return n if n and end <= size < end + (1 << 12) else 0

def _stl_encode(raw, prefix: int, triangles: int):
    """(params, payload); payload is None when the records do not look like triangles or do not shrink."""
    dec = _native.stl_probe(memoryview(raw)[prefix:prefix + STL_RECORD * triangles])
    if dec < 0: return b"", None
    return STL_PARAMS.pack(STL_MODEL, dec, prefix, triangles), _native.stl_encode(raw, dec, prefix, triangles)

def _stl_decode(params, data, raw_size):
    if len(params) < 1: raise VFAError("vulp-stl parameters are missing")
    if params[0] != STL_MODEL:
        raise VFAError(f"vulp-stl model {params[0]} is not implemented by this reader (VFA2 spec {SPEC_VERSION}). "
                       "Use a newer VFA.")
    if len(params) != STL_PARAMS.size: raise VFAError(f"vulp-stl parameters must be {STL_PARAMS.size} bytes, not {len(params)}")
    _, dec, prefix, triangles = STL_PARAMS.unpack(params)
    if dec > STL_MAXDEC or raw_size > STL_MAXRAW or prefix + STL_RECORD * triangles > raw_size:
        raise VFAError("vulp-stl parameters out of range")
    return _vulp_call(_native.stl_decode, data, raw_size, dec, prefix, triangles)

OBJ_MODEL, OBJ_MAXRAW = 1, 1 << 28           # vulp-obj params: model (1)
OBJ_MIN, OBJ_SOLID_MIN = 1 << 12, 1 << 14    # writer: smallest OBJ (or 3MF) file worth its own chunk, and with --solid, where
                                             # small ones do better together
OBJ_CHUNK = 1 << 26                          # writer: largest OBJ file for vulp-obj (it cannot be cut)
OBJ_MIN_GAIN_PCT = 1                         # writer: vulp-obj must write >= 1% less than vulp-lz; vulp-cm must beat it by as much

def obj_model_bytes(raw_size: int) -> int:
    """The most memory one vulp-obj encoder or decoder can use for a chunk of raw_size bytes: 48 MiB of tables, then
    the numbers, vertices and open edges, at most 12 bytes per byte of text."""
    return (48 << 20) + 12 * raw_size

def is_obj(path, head) -> bool:
    """A Wavefront OBJ file, by its name and its first bytes. (Compiled object files are .obj files too.)"""
    return str(path).lower().endswith(".obj") and len(head) > 0 and not any(b < 9 for b in head)

def _obj_decode(params, data, raw_size):
    if len(params) < 1: raise VFAError("vulp-obj parameters are missing")
    if params[0] != OBJ_MODEL:
        raise VFAError(f"vulp-obj model {params[0]} is not implemented by this reader (VFA2 spec {SPEC_VERSION}). "
                       "Use a newer VFA.")
    if len(params) != 1: raise VFAError(f"vulp-obj parameters must be 1 byte, not {len(params)}")
    if raw_size > OBJ_MAXRAW: raise VFAError("vulp-obj chunk is too large")
    if bytes(data[5:6]) != b"\0": raise VFAError("vulp-obj chunk does not hold OBJ text")      # 1: the XML of vulp-3mf
    return _vulp_call(_native.obj_decode, data, raw_size)

MF_MODEL, MF_MAXRAW, MF_MAXTEXT = 1, 1 << 28, 1 << 28    # vulp-3mf params: model (1)
MF_HEAD, MF_PART = struct.Struct("<III"), struct.Struct("<BII")      # parts, sizes of the two streams; one part
MF_STREAM = struct.Struct("<BBI")            # coder, params length, coded length (then the params and the coded bytes)
MF_TEXT = 0x80                               # part method flag: from the model text, not from the rest
MF_METHODS = frozenset((*range(0x01, 0x0A), *range(0x11, 0x1A), *range(0x22, 0x2B)))     # what _native.deflate can do
MF_CHUNK = 1 << 26                           # writer: largest 3MF file for vulp-3mf (it cannot be cut)
MF_MIN_PART = 64                             # smallest deflate stream that may be unpacked (starting a compressor takes time)

def mf_text_limit(raw_size: int) -> int:
    """The most a vulp-3mf chunk of raw_size bytes may hold unpacked: a small file must not unpack to gigabytes."""
    return min(MF_MAXTEXT, 16 * raw_size + (1 << 16))

def mf_model_bytes(raw_size: int, tbits: int = CM_MAXBITS) -> int:
    """The most memory one vulp-3mf encoder or decoder can use for a chunk of raw_size bytes, besides the chunk: both
    unpacked streams (twice in the encoder), and one coder at a time."""
    n = mf_text_limit(raw_size)
    return 3 * n + max(cm_model_bytes(tbits), obj_model_bytes(n))

def is_3mf(path, head) -> bool:
    """A 3MF model (a ZIP file), by its name and its first bytes."""
    return str(path).lower().endswith(".3mf") and bytes(head[:4]) == b"PK\3\4"

def _mf_stream(data, pos, size, text, name="vulp-3mf"):
    """Decode one stream of a vulp-3mf (or vulp-mesh) payload at pos: (bytes, position after it)."""
    if len(data) - pos < MF_STREAM.size: raise VFAError(f"{name} data is cut short")
    cid, plen, n = MF_STREAM.unpack_from(data, pos); pos += MF_STREAM.size
    if len(data) - pos < plen + n: raise VFAError(f"{name} data is cut short")
    params = bytes(data[pos:pos + plen]); pos += plen; body = bytes(data[pos:pos + n]); pos += n
    if cid == CODER_OBJ and text:
        if params != bytes((OBJ_MODEL,)) or body[5:6] != b"\1": raise VFAError("vulp-3mf model text has unknown parameters")
        return _vulp_call(_native.obj_decode, body, size), pos
    if cid not in (0, CODER_CM, CODER_LZ): raise VFAError(f"{name} data uses coder {cid}, which is not allowed there")
    return CODERS[cid].decode(params, body, size), pos

def _mf_decode(params, data, raw_size):
    if len(params) < 1: raise VFAError("vulp-3mf parameters are missing")
    if params[0] != MF_MODEL:
        raise VFAError(f"vulp-3mf model {params[0]} is not implemented by this reader (VFA2 spec {SPEC_VERSION}). "
                       "Use a newer VFA.")
    if len(params) != 1: raise VFAError(f"vulp-3mf parameters must be 1 byte, not {len(params)}")
    if raw_size > MF_MAXRAW: raise VFAError("vulp-3mf chunk is too large")
    if len(data) < MF_HEAD.size: raise VFAError("vulp-3mf data is cut short")
    data = memoryview(data); count, nrest, ntext = MF_HEAD.unpack_from(data); pos = MF_HEAD.size
    if nrest + ntext > mf_text_limit(raw_size): raise VFAError("vulp-3mf data unpacks to too much")
    if count * MF_PART.size > len(data) - pos: raise VFAError("vulp-3mf data is cut short")
    parts = list(MF_PART.iter_unpack(data[pos:pos + count * MF_PART.size])); pos += count * MF_PART.size
    # every sum is checked before anything is decoded
    left = [nrest, ntext]; total = 0
    for how, n, packed in parts:
        if how and how & ~MF_TEXT not in MF_METHODS: raise VFAError(f"vulp-3mf part has unknown method {how}")
        if not n or (packed < MF_MIN_PART if how else packed != n): raise VFAError("vulp-3mf part has impossible sizes")
        left[how >> 7] -= n; total += packed
    if left != [0, 0] or total != raw_size: raise VFAError("vulp-3mf parts do not add up")
    rest, pos = _mf_stream(data, pos, nrest, False); text, pos = _mf_stream(data, pos, ntext, True)
    if pos != len(data): raise VFAError("vulp-3mf data has trailing bytes")
    src = (memoryview(rest), memoryview(text)); at = [0, 0]; out = bytearray()
    for how, n, packed in parts:
        k = how >> 7; b = src[k][at[k]:at[k] + n]; at[k] += n
        out += _vulp_call(_native.deflate, b, how & ~MF_TEXT, packed) if how else b
    return bytes(out)

MESH_MODEL, MESH_MAXRAW = 1, 1 << 28         # vulp-mesh params: model (1)
MESH_HEAD = struct.Struct("<II")             # sizes of the layout and of the rest
MESH_CHUNK = 1 << 26                         # writer: largest file for vulp-mesh (it cannot be cut)
MESH_TYPES = {"char": 2, "int8": 2, "uchar": 3, "uint8": 3, "short": 4, "int16": 4, "ushort": 5, "uint16": 5, "int": 6, "int32": 6,
              "uint": 7, "uint32": 7, "float": 0, "float32": 0, "double": 1, "float64": 1}       # PLY names; number types of a layout
MESH_SIZES = (4, 8, 1, 1, 2, 2, 4, 4, 8)
ROLE_GEN, ROLE_POS, ROLE_NRM, ROLE_UV, ROLE_COL, ROLE_TAN, ROLE_BIN, ROLE_TRK, ROLE_EDG, ROLE_QUA = range(10)

SCENE_MODELS = 1, 2                          # vulp-scene params: model (1; 2 if the layout has an array of role 9)
SCENE_HEAD, SCENE_PART = struct.Struct("<IIIIB"), 10         # sizes of the image, the rest and the layout, parts, flags; bytes per part
SCENE_FBX = 1                                # flag: the sizes of FBX nodes stand in for their end positions
ZLIB_HEADS = (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda")

def mesh_model_bytes(raw_size: int, tbits: int = CM_MAXBITS) -> int:
    """The most memory one vulp-mesh encoder or decoder can use for a chunk of raw_size bytes, besides the chunk: 42 MiB
    of tables, 13 bytes per byte (vulp.h), the layout and the rest; or vulp-cm for the rest."""
    return max((42 << 20) + 16 * raw_size, cm_model_bytes(tbits) + 3 * raw_size)

def scene_limit(raw_size: int) -> int:
    """The most a vulp-scene chunk of raw_size bytes may hold unpacked: a small file must not unpack to gigabytes."""
    return min(MESH_MAXRAW, 5 * raw_size + (1 << 16))

def scene_model_bytes(raw_size: int, tbits: int = CM_MAXBITS) -> int:
    """The most memory one vulp-scene encoder or decoder can use for a chunk of raw_size bytes, besides the chunk."""
    return mesh_model_bytes(scene_limit(raw_size), tbits) + 2 * scene_limit(raw_size)

def _fbx_sizes(raw, back):
    """A binary FBX file with the size of each node in place of its end position (back: the other way round), or None if
    the nodes do not add up. Sizes repeat where positions do not."""
    n = len(raw); out = bytearray(raw)
    if n < 27: return None
    big = int.from_bytes(raw[23:27], "little") >= 7500; head = struct.Struct("<QQQB" if big else "<IIIB"); field = struct.Struct("<Q" if big else "<I")
    p = 27; open_ = []
    while p + head.size <= n:
        end, _, props, name = head.unpack_from(raw, p); q = p + head.size
        if not end:                                       # the end of a list of nodes; the outermost one ends the walk
            if not open_: return out
            if q != open_.pop(): return None
        else:
            size = end if back else end - p; end = p + size; q += name + props
            if not q <= end <= (open_[-1] if open_ else n): return None
            field.pack_into(out, p, end if back else size)
            if q < end: open_.append(end)
        p = q
        while open_ and p == open_[-1]: open_.pop()
    return None

def _mesh_decode(params, data, raw_size):
    if len(params) < 1: raise VFAError("vulp-mesh parameters are missing")
    if params[0] != MESH_MODEL:
        raise VFAError(f"vulp-mesh model {params[0]} is not implemented by this reader (VFA2 spec {SPEC_VERSION}). "
                       "Use a newer VFA.")
    if len(params) != 1: raise VFAError(f"vulp-mesh parameters must be 1 byte, not {len(params)}")
    if raw_size > MESH_MAXRAW: raise VFAError("vulp-mesh chunk is too large")
    if len(data) < MESH_HEAD.size: raise VFAError("vulp-mesh data is cut short")
    data = memoryview(data); nlay, nrest = MESH_HEAD.unpack_from(data)
    if nlay > raw_size + 1024 or nrest > raw_size: raise VFAError("vulp-mesh data unpacks to too much")
    layout, pos = _mf_stream(data, MESH_HEAD.size, nlay, False, "vulp-mesh"); rest, pos = _mf_stream(data, pos, nrest, False, "vulp-mesh")
    return _vulp_call(_native.mesh_decode, data[pos:], layout, rest, raw_size)

def _scene_decode(params, data, raw_size):
    """The image is made of parts of the file, some of them unpacked, sorted into streams; vulp-mesh codes it."""
    if len(params) < 1: raise VFAError("vulp-scene parameters are missing")
    if params[0] not in SCENE_MODELS:
        raise VFAError(f"vulp-scene model {params[0]} is not implemented by this reader (VFA2 spec {SPEC_VERSION}). "
                       "Use a newer VFA.")
    if len(params) != 1: raise VFAError(f"vulp-scene parameters must be 1 byte, not {len(params)}")
    if raw_size > MESH_MAXRAW: raise VFAError("vulp-scene chunk is too large")
    if len(data) < SCENE_HEAD.size: raise VFAError("vulp-scene data is cut short")
    data = memoryview(data); nimage, nrest, nlay, count, flags = SCENE_HEAD.unpack_from(data)
    if nimage > scene_limit(raw_size) or nrest > nimage or nlay > nimage + 1024 or count > raw_size // 16 + 64:
        raise VFAError("vulp-scene data unpacks to too much")
    if flags & ~SCENE_FBX: raise VFAError(f"vulp-scene data has unknown flags {flags}")
    info, pos = _mf_stream(data, SCENE_HEAD.size, nrest + nlay + count * SCENE_PART, False, "vulp-scene"); info = memoryview(info)
    table = bytes(info[nrest + nlay:]); hows, streams = table[:count], table[count:2 * count]
    sizes, packed = (struct.unpack_from(f"<{count}I", table, k * count) for k in (2, 6))
    at = [0] * 257; total = 0                              # every sum is checked before anything is made
    for how, s, n, k in zip(hows, streams, sizes, packed):
        if not n or (k < 16 or how & 0x3f not in MF_METHODS if how else k): raise VFAError("vulp-scene part has an unknown method or impossible sizes")
        at[s + 1] += n; total += k if how else n
    at = list(itertools.accumulate(at))
    if at[-1] != nimage or total != raw_size: raise VFAError("vulp-scene parts do not add up")
    image = memoryview(_vulp_call(_native.mesh_decode, data[pos:], info[nrest:nrest + nlay], info[:nrest], nimage)); out = bytearray()
    for how, s, n, k in zip(hows, streams, sizes, packed):
        b = image[at[s]:at[s] + n]; at[s] += n
        out += ZLIB_HEADS[how >> 6] + _vulp_call(_native.deflate, b, how & 0x3f, k - 6) + zlib.adler32(b).to_bytes(4, "big") if how else b
    if flags & SCENE_FBX:
        out = _fbx_sizes(out, True)
        if out is None: raise VFAError("vulp-scene data does not hold FBX nodes")
    return bytes(out)

def _filter_codec(fid, name):
    """Filters in this revision are size-preserving bijections; params are the filter's own bytes (VFA2.md)."""
    return Codec(fid, name, lambda raw, params=b"": (params, _vulp_call(_native.filter_fwd, fid, params, raw)),
                 lambda params, data, raw_size: _vulp_call(_native.filter_inv, fid, params, data))

CODERS: Dict[int, Codec] = {0: Codec(0, "stored", _stored_encode, _stored_decode),
                            1: Codec(1, "vulp-tans", _tans_encode, _tans_decode),
                            2: Codec(2, "vulp-cm", _cm_encode, _cm_decode),
                            3: Codec(3, "vulp-lz", _lz_encode, _lz_decode),
                            4: Codec(4, "vulp-stl", None, _stl_decode),      # written by Writer2(stl=True) only
                            5: Codec(5, "vulp-obj", None, _obj_decode),      # written by Writer2(obj=True) only
                            6: Codec(6, "vulp-3mf", None, _mf_decode),       # written by Writer2(mf=True) only
                            7: Codec(7, "vulp-mesh", None, _mesh_decode),    # written by Writer2(ply=True) only
                            8: Codec(8, "vulp-scene", None, _scene_decode)}  # written by Writer2(fbx=True or glb=True) only
CODER_CM = 2
CODER_LZ = 3
CODER_STL = 4
CODER_OBJ = 5
CODER_3MF = 6
CODER_MESH = 7
CODER_SCENE = 8
FILTERS: Dict[int, Codec] = {0: _filter_codec(0, "none"), 1: _filter_codec(1, "delta"), 2: _filter_codec(2, "shuffle"),
                             3: _filter_codec(3, "bcj-x86"), 4: _filter_codec(4, "bcj-arm64")}
SEGMENTED = 6
SEG = struct.Struct("<IBB")                  # segment: length, filter id, params length (then the params)

def seg_pack(segs) -> bytes:
    """segs: [(length, filter id, params)] -> params of filter 6 'segmented'."""
    out = bytearray(struct.pack("<I", len(segs)))
    for ln, fid, fp in segs: out += SEG.pack(ln, fid, len(fp)) + fp
    return bytes(out)

def seg_unpack(params: bytes, raw_size: int):
    """Strict parse: every segment non-empty, a plain filter (0..4, never 6), lengths sum to the chunk size."""
    if len(params) < 4: raise VFAError("segmented filter parameters truncated")
    n, = struct.unpack_from("<I", params, 0); pos = 4; segs = []; total = 0
    if n == 0 or n > (len(params) - 4) // SEG.size: raise VFAError("segmented filter: bad segment count")
    for _ in range(n):
        if pos + SEG.size > len(params): raise VFAError("segmented filter parameters truncated")
        ln, fid, pl = SEG.unpack_from(params, pos); pos += SEG.size
        if pos + pl > len(params): raise VFAError("segmented filter parameters truncated")
        fp = bytes(params[pos:pos + pl]); pos += pl
        if ln == 0 or fid not in FILTERS or fid == SEGMENTED:
            raise VFAError(f"segmented filter: segment uses filter id {fid} ({FILTER_NAMES.get(fid, 'unknown')}), "
                           "which is not allowed or not implemented here")
        segs.append((ln, fid, fp)); total += ln
    if pos != len(params): raise VFAError("segmented filter parameters have trailing bytes")
    if total != raw_size: raise VFAError(f"segmented filter covers {total} bytes, chunk has {raw_size}")
    return segs

def _seg_apply(params, data, inverse):
    segs = seg_unpack(params, len(data)); out = bytearray(); pos = 0
    for ln, fid, fp in segs:
        piece = data[pos:pos + ln]; pos += ln
        out += _vulp_call(_native.filter_inv if inverse else _native.filter_fwd, fid, fp, piece)
    return bytes(out)

FILTERS[SEGMENTED] = Codec(SEGMENTED, "segmented", lambda raw, params=b"": (params, _seg_apply(params, raw, False)),
                           lambda params, data, raw_size: _seg_apply(params, data, True))
# ids reserved for later milestones - named so a reader can say exactly what it is missing
RESERVED_CODERS: Dict[int, str] = {}
RESERVED_FILTERS = {5: "text (reserved)"}
CODER_NAMES = {**{k: v.name for k, v in CODERS.items()}, **RESERVED_CODERS}
FILTER_NAMES = {**{k: v.name for k, v in FILTERS.items()}, **RESERVED_FILTERS}

def filter_label(fid: int, params: bytes) -> str:
    name = FILTER_NAMES.get(fid, f"#{fid}")
    if fid == 1 and len(params) == 1: return f"delta:{params[0]}"
    if fid == 2 and len(params) == 2: return f"{'bitshuffle' if params[1] else 'shuffle'}:{params[0]}"
    if fid == SEGMENTED:
        return f"segmented({struct.unpack_from('<I', params)[0]})" if len(params) >= 4 else "segmented"
    return name

def parse_filter(spec: str):
    """CLI filter spec -> None (auto) or (id, params). auto | none | delta:N | shuffle:K | bitshuffle:K | bcj-x86 | bcj-arm64"""
    s = spec.strip().lower()
    if s == "auto": return None
    name, _, arg = s.partition(":")
    try:
        if name == "none" and not arg: return (0, b"")
        if name == "delta" and 1 <= int(arg) <= 32: return (1, bytes([int(arg)]))
        if name in ("shuffle", "bitshuffle") and int(arg) in (2, 4, 8, 16): return (2, bytes([int(arg), name == "bitshuffle"]))
        if name == "bcj-x86" and not arg: return (3, b"")
        if name == "bcj-arm64" and not arg: return (4, b"")
    except ValueError: pass
    raise ValueError(f"unknown filter {spec!r} (auto, none, delta:N, shuffle:K, bitshuffle:K, bcj-x86, bcj-arm64)")

# ---------------------------------------------------------------- classifier (encoder only; integer arithmetic only)

CANDIDATES = [(0, b""), (1, b"\x01"), (1, b"\x02"), (1, b"\x04"), (1, b"\x08"), (2, b"\x02\x00"), (2, b"\x04\x00"),
              (2, b"\x08\x00"), (2, b"\x04\x01"), (2, b"\x08\x01"), (3, b""), (4, b"")]
SAMPLE_PIECE, SAMPLE_PIECES = 1 << 16, 4
# cross-chunk dedup (writer only; readers just follow extents)
CDC_MIN, CDC_AVG_LOG, CDC_MAX = 1 << 14, 16, 1 << 18       # segments 16 KiB .. 256 KiB, about 64 KiB on average
CDC_READ = 1 << 23
DEDUP_MIN = 1 << 12                                         # smaller segments (file tails) are not worth an extent
DEDUP_MAX_SEGMENTS = 1 << 20                                # index cap: ~64 GiB of distinct data, ~200 MiB of RAM
MIN_GAIN_DIV = 64                            # a filter must beat 'none' by more than 1/64 (~1.6%) of the estimate

def _sample(raw) -> List[bytes]:
    n = len(raw)
    if n <= SAMPLE_PIECE * SAMPLE_PIECES: return [bytes(raw)]
    out = []
    for i in range(SAMPLE_PIECES):           # evenly spread, 64-byte aligned so element strides stay aligned
        off = (i * (n - SAMPLE_PIECE) // (SAMPLE_PIECES - 1)) & ~63
        out.append(bytes(raw[off:off + SAMPLE_PIECE]))
    return out

def _hint(raw) -> str:
    b = bytes(raw[:4])
    if b[:2] == b"MZ": return "PE/MZ header"
    if b == b"\x7fELF": return "ELF header"
    if b in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"): return "Mach-O header"
    return ""

UNIT_BIG = 1 << 18                           # a file piece this large is classified on its own
UNIT_MAX = 1 << 23                           # ... in units of at most 8 MiB
UNIT_RUN = 1 << 20                           # small files are pooled into runs of about 1 MiB

def units(pieces: List[Tuple[int, int]], total: int) -> List[Tuple[int, int]]:
    """Cut a chunk into classification units from its file pieces [(offset, length)] (file boundaries)."""
    out: List[Tuple[int, int]] = []; run = None
    def flush():
        nonlocal run
        if run: out.append(run); run = None
    for off, ln in sorted(pieces):
        if ln >= UNIT_BIG:
            flush()
            for o in range(off, off + ln, UNIT_MAX): out.append((o, min(UNIT_MAX, off + ln - o)))
        else:
            run = (run[0], off + ln - run[0]) if run else (off, ln)
            if run[1] >= UNIT_RUN: flush()
    flush()
    # gaps (cannot happen with the writer's own extents, but never leave bytes uncovered)
    cov = []; pos = 0
    for off, ln in out:
        if off > pos: cov.append((pos, off - pos))
        cov.append((off, ln)); pos = off + ln
    if pos < total: cov.append((pos, total - pos))
    return [u for u in cov if u[1]]

def route(raw, pieces=None, coder: int = 1) -> Tuple[int, bytes, dict]:
    """Choose the filter for a whole chunk: classify each unit; one filter if they agree, else filter 6 'segmented'."""
    us = units(pieces or [(0, len(raw))], len(raw))
    segs = []; seginfo = []
    mv = memoryview(raw)
    for off, ln in us:
        fid, fp, info = classify(mv[off:off + ln], coder)
        info = {"off": off, "len": ln, "filter": filter_label(fid, fp), **info}
        if segs and segs[-1][1:] == (fid, fp):
            segs[-1] = (segs[-1][0] + ln, fid, fp); seginfo[-1]["len"] += ln; seginfo[-1]["merged"] = seginfo[-1].get("merged", 1) + 1
        else:
            segs.append((ln, fid, fp)); seginfo.append(info)
    if len(segs) == 1:
        info = seginfo[0]; info.pop("off", None); info.pop("len", None); info.pop("filter", None)
        return segs[0][1], segs[0][2], info
    return SEGMENTED, seg_pack(segs), {"why": f"{len(segs)} segments with different filters", "segments": seginfo}

CLASSIFY_LZ_LEVEL = 1                        # the classifier compresses samples fast; the chunk itself uses --level
SHORTLIST = 2                                # vulp-lz: besides 'none', try this many best order-0 candidates

def _code_hints(pieces) -> List[Tuple[int, bytes]]:
    """Filters worth an LZ trial because the sample looks like machine code (integer counts only)."""
    n = sum(len(p) for p in pieces) or 1; out = []
    e8 = sum(p.count(b"\xe8") + p.count(b"\xe9") for p in pieces)
    if e8 * 250 >= n: out.append((3, b""))                          # >= 0.4% E8/E9 bytes: x86 calls/jumps
    bl = 0
    for p in pieces:                                                # top byte of aligned LE words: 0x94..0x97 = BL
        top = p[3::4]; bl += sum(top.count(x) for x in (0x94, 0x95, 0x96, 0x97))
    if bl * 4 * 50 >= n: out.append((4, b""))                       # >= 2% of words are BL: ARM64 code
    return out

def classify(raw, coder: int = 1) -> Tuple[int, bytes, dict]:
    """Pick a filter for one unit. Returns (filter id, params, routing info). Deterministic: integer costs, ties
    go to the earlier candidate. Every candidate gets an order-0 estimate (what vulp-tans codes). For vulp-lz the
    order-0 statistics are not what matters (BCJ, for one, helps matches, not byte statistics), so 'none', the best
    order-0 candidates and the code filters suggested by the sample are compressed with vulp-lz (fast level) and
    the smallest actual output wins."""
    pieces = _sample(raw); est = {}
    for fid, params in CANDIDATES:
        c = 0
        for pc in pieces:
            c += _native.cost(_native.filter_fwd(fid, params, pc) if fid else pc)
        est[filter_label(fid, params)] = (c + (8 << 16) - 1) >> 19          # Q16 bits -> bytes, rounded up
    sampled = sum(len(p) for p in pieces)
    if coder == CODER_LZ and NATIVE:
        ranked = sorted(CANDIDATES[1:], key=lambda c: (est[filter_label(*c)], CANDIDATES.index(c)))
        trial = [(0, b"")] + ranked[:SHORTLIST]
        for c in _code_hints(pieces):
            if c not in trial: trial.append(c)
        lz = {}
        for fid, params in trial:
            size = 0
            for pc in pieces:
                data = _native.filter_fwd(fid, params, pc) if fid else pc
                enc = _native.lz_encode(data, CLASSIFY_LZ_LEVEL)
                size += len(enc) if enc is not None else len(pc)
            lz[filter_label(fid, params)] = size
        est = {"lz": lz}                          # the decision is made on these; order-0 numbers only chose the shortlist
        base = lz["none"]; best = (0, b""); best_c = base
        for fid, params in trial[1:]:
            c = lz[filter_label(fid, params)]
            if c < best_c: best, best_c = (fid, params), c
    else:
        base = est["none"]; best = (0, b""); best_c = base
        for fid, params in CANDIDATES[1:]:
            c = est[filter_label(fid, params)]
            if c < best_c: best, best_c = (fid, params), c
    if best != (0, b"") and (base - best_c) * MIN_GAIN_DIV <= base:
        why = f"no filter beat 'none' by more than 1/{MIN_GAIN_DIV} (best {filter_label(*best)} {best_c} B vs {base} B)"
        best = (0, b"")
    elif best == (0, b""):
        why = f"'none' had the lowest estimate ({base} B)"
    else:
        why = f"{filter_label(*best)} lowest estimate: {best_c} B vs none {base} B ({(base - best_c) * 100 // max(base, 1)}% smaller)"
    hint = _hint(raw)
    info = {"why": why + (f"; {hint}" if hint else ""), "sampled": sampled, "est": est}
    return best[0], best[1], info

def _codec(table, reserved, kind, cid, where):
    c = table.get(cid)
    if c is None or c.decode is None:
        what = reserved.get(cid, "unknown")
        raise VFAError(f"{where} uses {kind} id {cid} ({what}), which this reader (VFA2 spec {SPEC_VERSION}) "
                       "does not implement. Use a newer VFA.")
    return c

# ---------------------------------------------------------------- keys

def _derive_keys(password: bytes, kdf_id, t, m, p, salt) -> Tuple[bytes, bytes]:
    master = vx._kdf(password, kdf_id, t, m, p, salt)
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    except Exception:
        raise VFAError("This archive is encrypted; this build lacks the 'cryptography' package.")
    okm = HKDF(algorithm=hashes.SHA256(), length=64, salt=salt, info=b"VFA2 keys v1").derive(master)
    return okm[:32], okm[32:]          # data key, index key

def _aesgcm(key):
    if not vx.HAVE_AESGCM: raise VFAError("AES-GCM unavailable in this build (needs 'cryptography').")
    return vx.AESGCM(key)

def _encode_chunk(raw, coder, fid, fp, level, info=None):
    """Encode one chunk without touching writer state.

    This is deliberately a pure worker operation.  Frame writes, encryption, chunk
    indexes, and routing records remain on the writer thread so the archive stays
    ordered and deterministic while codec work can use multiple cores.
    """
    fparams, fdata = FILTERS[fid].encode(raw, fp)
    cparams, payload = CODERS[coder].encode(fdata, level)
    if coder == CODER_CM:                 # keep cm only when it earns its slow decode cost
        lp, lpay = _lz_encode(fdata, level)
        cm_size = len(payload) if payload is not None else None

        def written(cp, pay):
            return len(pay) + (2 + len(fparams) + len(cp) if (fparams or cp) else 0)

        lz_w = min(written(lp, lpay), len(raw)) if lpay is not None else len(raw)
        if payload is None or written(cparams, payload) * 100 > lz_w * (100 - CM_MIN_GAIN_PCT):
            coder, cparams, payload = CODER_LZ, lp, lpay
        if payload is not None and written(cparams, payload) >= len(raw):
            payload = None
        info = dict(info or {})
        info["why"] = (info.get("why", "") + f"; vulp-cm {cm_size if cm_size is not None else 'no gain'} B, "
                       f"vulp-lz {len(lpay) if lpay is not None else 'no gain'} B: kept {CODERS[coder].name}").lstrip("; ")
    if coder != 0 and (payload is None or len(payload) >= len(raw)):
        got = "no smaller output" if payload is None else f"{len(payload)} B >= {len(raw)} B raw"
        info = dict(info or {})
        info["why"] = (info.get("why", "") + f"; {CODERS[coder].name} gave {got}, stored instead").lstrip("; ")
        fid, fparams, coder, cparams, payload = 0, b"", 0, b"", raw
    return fid, fparams, coder, cparams, payload, info

def _encode_stl_chunk(raw, prefix, triangles, coder, filt, level):
    """Encode a chunk of STL triangles with vulp-stl, or as an ordinary chunk of `coder` if that does not pay off.
    A pure worker operation like _encode_chunk."""
    fid, fp, info = route(raw, None, CODER_LZ) if filt is None else (*filt, {"why": "forced (--filter)"})
    cparams, payload = _stl_encode(raw, prefix, triangles)
    if payload is None: return _encode_chunk(raw, coder, fid, fp, level, info)
    fparams, fdata = FILTERS[fid].encode(raw, fp)
    _, lz = _lz_encode(fdata, level)
    lz_w = min(len(lz) + (2 + len(fparams) if fparams else 0), len(raw)) if lz is not None else len(raw)
    if (len(payload) + 2 + len(cparams)) * 100 <= lz_w * (100 - STL_MIN_GAIN_PCT):
        return 0, b"", CODER_STL, cparams, payload, {
            "why": f"binary STL, {triangles} triangles; vulp-stl {len(payload)} B, vulp-lz "
                   f"{len(lz) if lz is not None else 'no gain'} B: kept vulp-stl"}
    info = {**info, "why": f"binary STL, but vulp-stl gave {len(payload)} B; {info.get('why', '')}"}
    return _encode_chunk(raw, coder, fid, fp, level, info)

def _mesh_wins(payload, other) -> bool:
    """Whether a mesh coder's payload (with 1 byte of parameters) is to be kept over what _encode_chunk returned."""
    other_w = len(other[4]) + (2 + len(other[1]) + len(other[3]) if other[1] or other[3] else 0); w = len(payload) + 3
    if other[2] == CODER_CM: return other_w * 100 > w * (100 - OBJ_MIN_GAIN_PCT)       # vulp-cm unpacks about 10x slower
    return w * 100 <= other_w * (100 - OBJ_MIN_GAIN_PCT)

def _encode_obj_chunk(raw, coder, filt, level):
    """Encode an OBJ file with vulp-obj, or as an ordinary chunk of `coder` if that does not pay off. A pure worker
    operation like _encode_chunk."""
    fid, fp, info = route(raw, None, CODER_LZ) if filt is None else (*filt, {"why": "forced (--filter)"})
    payload = _native.obj_encode(raw); other = _encode_chunk(raw, coder, fid, fp, level, info)
    if payload is None: return other
    keep = _mesh_wins(payload, other)
    sizes = f"vulp-obj {len(payload)} B, {CODERS[other[2]].name} {len(other[4])} B"
    if keep: return 0, b"", CODER_OBJ, bytes((OBJ_MODEL,)), payload, {"why": f"OBJ model; {sizes}: kept vulp-obj"}
    return (*other[:5], {**(other[5] or {}), "why": f"OBJ model, but {sizes}; {(other[5] or {}).get('why', '')}"})

def _mf_split(raw):
    """Take a 3MF file apart: (parts, rest, model text), or None if none of its deflate streams can be made again
    exactly. Anything odd about the ZIP structure only means that those bytes are kept as they are."""
    import zipfile
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z: members = sorted(z.infolist(), key=lambda m: m.header_offset)
    except Exception: return None                         # the zipfile module raises all sorts on damaged files
    parts = []; streams = (bytearray(), bytearray()); mv = memoryview(raw); done = 0; room = mf_text_limit(len(raw)) - len(raw)
    tried = 0; work = 2 * mf_text_limit(len(raw))         # a ZIP can list one stream a thousand times: look at no byte twice,
                                                          # and do not unpack without end what is then not used

    def plain(end):
        nonlocal done
        if end > done: parts.append((0, end - done, end - done)); streams[0].extend(mv[done:end]); done = end
    for m in members:
        a = m.header_offset
        if m.compress_type != zipfile.ZIP_DEFLATED or m.flag_bits & 1 or m.compress_size < MF_MIN_PART or a < tried or a + 30 > len(raw): continue
        a += 30 + sum(struct.unpack_from("<HH", raw, a + 26)); b = a + m.compress_size
        if b > len(raw): continue
        if work <= 0: break
        tried = b
        d = zlib.decompressobj(-15)
        try: text = d.decompress(mv[a:b], max(1, room))
        except zlib.error: continue
        work -= len(text)
        if not text or not d.eof or d.unused_data or len(text) > room: continue
        how = _native.deflate_find(text, mv[a:b])
        if not how: continue
        k = m.filename.lower().endswith(".model"); plain(a); room -= len(text)
        parts.append((how | (MF_TEXT if k else 0), len(text), b - a)); streams[k].extend(text); done = b
    if not parts: return None
    plain(len(raw))
    return parts, bytes(streams[0]), bytes(streams[1])

def _encode_3mf_chunk(raw, coder, filt, level):
    """Encode a 3MF file with vulp-3mf, or as an ordinary chunk of `coder` if that does not pay off. A pure worker
    operation like _encode_chunk."""
    fid, fp, info = route(raw, None, CODER_LZ) if filt is None else (*filt, {"why": "forced (--filter)"})
    other = _encode_chunk(raw, coder, fid, fp, level, info); split = _mf_split(raw)
    if split is None: return (*other[:5], {**(other[5] or {}), "why": f"3MF model that cannot be unpacked and remade; {(other[5] or {}).get('why', '')}"})
    parts, rest, text = split; payload = bytearray(MF_HEAD.pack(len(parts), len(rest), len(text)) + b"".join(MF_PART.pack(*p) for p in parts)); names = []
    for data in (rest, text):
        best = _encode_chunk(data, coder, 0, b"", level) if data else (0, b"", 0, b"", b"", None)
        mesh = _native.obj_encode(data, 1) if data and data is text else None
        cid, cparams, body = (CODER_OBJ, bytes((OBJ_MODEL,)), mesh) if mesh is not None and _mesh_wins(mesh, best) else best[2:5]
        payload += MF_STREAM.pack(cid, len(cparams), len(body)) + cparams + body; names.append(CODERS[cid].name)
    payload = bytes(payload); made = sum(1 for p in parts if p[0])
    sizes = f"vulp-3mf {len(payload)} B ({made} streams unpacked, model text {names[1]}), {CODERS[other[2]].name} {len(other[4])} B"
    if _mesh_wins(payload, other): return 0, b"", CODER_3MF, bytes((MF_MODEL,)), payload, {"why": f"3MF model; {sizes}: kept vulp-3mf"}
    return (*other[:5], {**(other[5] or {}), "why": f"3MF model, but {sizes}; {(other[5] or {}).get('why', '')}"})

def is_ply(path, head) -> bool:
    """A binary PLY file, by its name and its first bytes."""
    return str(path).lower().endswith(".ply") and re.match(rb"ply\r?\n(?:[^\n]*\n){0,9}?format binary_(little|big)_endian ", bytes(head)) is not None

def _array(role, ty, big, nc, n, off, step, per=1):
    """One array of a layout: n rows of nc numbers, in runs of per rows that start step bytes apart."""
    return role | ty << 8 | big << 12, nc, n, off, step, per

def _ply_layouts(raw):
    """Layouts for a binary PLY file, best first. Whatever they get wrong, mesh_encode refuses or the rest holds."""
    end = re.compile(rb"^end_header\r?\n", re.M).search(raw, 0, 1 << 16)
    if not end: return
    big = False; elements = []
    try:
        for line in raw[:end.start()].decode("latin-1").splitlines():
            w = line.split()
            if not w: continue
            if w[0] == "format": big = w[1] == "binary_big_endian"
            elif w[0] == "element": elements.append((w[1], int(w[2]), []))
            elif w[0] == "property":
                if len(w) != (5 if w[1] == "list" else 3): return
                elements[-1][2].append((w[-1], *(MESH_TYPES[x] for x in (w[2:4] if w[1] == "list" else w[1:2]))))
    except (IndexError, KeyError, ValueError): return
    pos = end.end(); verts = None; faces = None; corner = []; tables = []

    def scalars(props, n, first, step):                   # neighbours with the same type and meaning become one array
        out = []; last = None; off = first
        for name, ty in props:
            if name in ("x", "y", "z"): key = (ROLE_POS, 0)
            elif name in ("nx", "ny", "nz"): key = (ROLE_NRM, 0)
            elif re.fullmatch(r"(diffuse_)?(red|green|blue)|alpha|[rgb]", name): key = (ROLE_COL, 0)
            elif re.fullmatch(r"texture_[uv]|[uvst]", name): key = (ROLE_UV, 0)
            else: key = (ROLE_GEN, name.rstrip("0123456789"))
            if (key, ty) == last and out[-1][1] < 64: out[-1][1] += 1
            else: out.append([key[0], 1, ty, off]); last = (key, ty)
            off += MESH_SIZES[ty]
        bad = [r for r, nc, ty, _ in out if (r == ROLE_POS and (nc != 3 or ty > 1)) or (r == ROLE_NRM and (nc != 3 or ty > 5))]
        # packed bits (compressed splats) are not numbers: they stay in the rest
        return [_array(ROLE_GEN if r in bad else r, ty, big, nc, n, o, step) for r, nc, ty, o in out if ty != 7]
    for name, n, props in elements:
        if n < 0 or n > len(raw): break                   # damaged: every row has at least one byte
        if not n or not props: continue
        if all(len(p) == 2 for p in props):
            step = sum(MESH_SIZES[p[1]] for p in props)
            if pos + n * step > len(raw): break
            a = scalars(props, n, pos, step); pos += n * step
            if name == "vertex" and a and a[0][0] & 255 == ROLE_POS: verts = a
            else: tables += a
            continue
        # lists: if every row is like the first one, this is a table too; else the rows can only be walked
        off = pos; parts = []; step = 0; same = True
        for p in props:
            count = 0; size = MESH_SIZES[p[1]]
            if len(p) == 3:
                if off + size > len(raw): return
                count = int.from_bytes(raw[off:off + size], "big" if big else "little"); size += count * MESH_SIZES[p[2]]
            parts.append((p, off, count)); off += size
        step = off - pos; same = pos + n * step <= len(raw)
        for p, o, count in parts:
            if len(p) == 3 and same: same = all(raw[o + k:pos + n * step:step] == raw[o + k:o + k + 1] * n for k in range(MESH_SIZES[p[1]]))
        index = next((x for x in parts if len(x[0]) == 3 and x[0][0] in ("vertex_indices", "vertex_index")), None)
        whole = index and name == "face" and not faces and 2 <= index[0][2] <= 7
        if not same:
            if whole and sum(len(p) == 3 for p in props) == 1:
                gap = sum(MESH_SIZES[p[1]] for p in props if len(p) == 2)
                faces = (index[0][2] | big << 4 | MESH_SIZES[index[0][1]] << 8, 0, n, index[1], gap)
            break
        scalar = [x for x in parts if len(x[0]) == 2]
        for p, o, _ in scalar: tables += scalars([p], n, o, step)
        if whole and 3 <= index[2] <= 255:
            p, o, count = index; c = MESH_SIZES[p[1]]
            faces = (p[2] | big << 4 | c << 8, count, n, o, step - c - count * MESH_SIZES[p[2]])
        for p, o, count in parts:
            if len(p) == 2 or not count or (faces and index and p is index[0]) or p[2] == 7: continue
            o += MESH_SIZES[p[1]]
            if faces and index and p[0] == "texcoord" and count == 2 * index[2]: corner.append(_array(ROLE_UV, p[2], big, 2, n * index[2], o, step, index[2]))
            else: tables.append(_array(ROLE_GEN, p[2], big, 1, n * count, o, step, count))
        pos += n * step
    def words(*groups): return struct.pack(f"<{sum(map(len, groups))}I", *itertools.chain(*groups))
    plain = list(itertools.chain(*((0, *a) for a in tables)))
    if verts:
        if faces: yield words((1, len(verts), len(corner), 1), *verts, faces, *corner, plain)
        yield words((1, len(verts), 0, 0), *verts, plain)
    elif tables: yield words(plain)

def _encode_ply_chunk(raw, coder, filt, level):
    """Encode a PLY file with vulp-mesh, or as an ordinary chunk of `coder` if that does not pay off. A pure worker
    operation like _encode_chunk."""
    fid, fp, info = route(raw, None, CODER_LZ) if filt is None else (*filt, {"why": "forced (--filter)"})
    other = _encode_chunk(raw, coder, fid, fp, level, info)
    for layout in _ply_layouts(bytes(raw)):
        made = _native.mesh_encode(raw, layout) if len(layout) <= len(raw) + 1024 else None      # the decoder's limit
        if made is not None: break
    else: return (*other[:5], {**(other[5] or {}), "why": f"PLY model that vulp-mesh does not take; {(other[5] or {}).get('why', '')}"})
    body, rest = made; payload = bytearray(MESH_HEAD.pack(len(layout), len(rest)))
    for data in (layout, rest):
        cid, cparams, packed = _encode_chunk(data, coder, 0, b"", level)[2:5] if data else (0, b"", b"")
        payload += MF_STREAM.pack(cid, len(cparams), len(packed)) + cparams + packed
    payload = bytes(payload + body)
    sizes = f"vulp-mesh {len(payload)} B ({len(rest)} B of the file left to {CODERS[coder].name}), {CODERS[other[2]].name} {len(other[4])} B"
    if _mesh_wins(payload, other): return 0, b"", CODER_MESH, bytes((MESH_MODEL,)), payload, {"why": f"PLY model; {sizes}: kept vulp-mesh"}
    return (*other[:5], {**(other[5] or {}), "why": f"PLY model, but {sizes}; {(other[5] or {}).get('why', '')}"})

def is_fbx(path, head) -> bool:
    """A binary FBX file, by its name and its first bytes."""
    return str(path).lower().endswith(".fbx") and bytes(head[:21]) == b"Kaydara FBX Binary  \0"

FBX_ARRAYS = {b"f"[0]: 0, b"d"[0]: 1, b"l"[0]: 8, b"i"[0]: 6, b"b"[0]: 3, b"c"[0]: 3}       # property types: number types of a layout
FBX_FIXED = {b"Y"[0]: 2, b"C"[0]: 1, b"B"[0]: 1, b"I"[0]: 4, b"F"[0]: 4, b"D"[0]: 8, b"L"[0]: 8}

def _fbx_arrays(raw):
    """The arrays of an FBX file: (node name, number type, numbers, packed?, position, size, geometry, layer), up to where
    the structure makes no sense."""
    head = struct.Struct("<QQQB" if int.from_bytes(raw[23:27], "little") >= 7500 else "<IIIB"); p = 27; open_ = [(len(raw), 0, 0)]
    while p + head.size <= len(raw):
        end, _, props, size = head.unpack_from(raw, p); q = p + head.size; name = raw[q:q + size]; q += size
        if not end:
            if len(open_) == 1 or p + head.size != open_[-1][0]: return
            p = open_.pop()[0]
        else:
            last = q + props; top, geo, layer = open_[-1]
            if not last <= end <= top: return
            if name in (b"Geometry", b"Model", b"Shape", b"Deformer"): geo = p
            if name.startswith(b"LayerElement"): layer = p
            while q < last:
                kind = raw[q]; q += 1
                if kind in FBX_FIXED: q += FBX_FIXED[kind]
                elif kind in b"SR" and q + 4 <= last: q += 4 + int.from_bytes(raw[q:q + 4], "little")
                elif kind in FBX_ARRAYS and q + 12 <= last:
                    n, packed, size = struct.unpack_from("<III", raw, q); q += 12
                    if size > last - q: return
                    yield name, FBX_ARRAYS[kind], n, packed, q, size, geo, layer
                    q += size
                else: return
            if last < end: open_.append((end, geo, layer))
            p = last
        while len(open_) > 1 and p == open_[-1][0]: open_.pop()

def _fbx_meshes(arrays):
    """Which of the arrays (_fbx_arrays, with the unpacked bytes in place of the position) form meshes: for each mesh the
    arrays per vertex [(role, array, numbers per row)], the faces, and the arrays per corner [(..., index array or None)]."""
    groups = {}
    for i, a in enumerate(arrays):
        if a[6]: groups.setdefault(a[6], []).append(i)
    for v in groups.values():
        named = {}
        for i in v: named.setdefault(arrays[i][0], i)
        P = named.get(b"Vertices"); F = named.get(b"PolygonVertexIndex")
        if P is None or F is None or arrays[P][1] > 1 or arrays[P][2] % 3 or arrays[F][1] != 6: continue
        def ints(i): return struct.unpack(f"<{arrays[i][2]}i", arrays[i][4])
        corner = ints(F); nv = arrays[P][2] // 3; nc = len(corner); ends = [-1, *(k for k, x in enumerate(corner) if x < 0)]
        # the last corner of a face is inverted
        if ends[-1] != nc - 1 or max(corner) >= nv or min(corner) < -nv or not all(3 <= b - a <= 255 for a, b in zip(ends, ends[1:])): continue
        used = {P, F}; verts = [(ROLE_POS, P, 3)]; corners = []; layers = {}
        for i in v: layers.setdefault(arrays[i][7], {}).setdefault(arrays[i][0], i)
        edges = named.get(b"Edges")
        if edges is not None and arrays[edges][1] == 6: corners.append((ROLE_EDG, edges, 1, None)); used.add(edges)
        for role, name, index, w in ((ROLE_NRM, b"Normals", b"NormalsIndex", 3), (ROLE_UV, b"UV", b"UVIndex", 2), (ROLE_TAN, b"Tangents", b"TangentsIndex", 3),
                                     (ROLE_BIN, b"Binormals", b"BinormalsIndex", 3), (ROLE_COL, b"Colors", b"ColorIndex", 4)):
            for d in layers.values():
                a = d.get(name); x = d.get(index)
                if a is None or a in used or arrays[a][1] > 1 or arrays[a][2] % w: continue
                n = arrays[a][2] // w
                if x is not None:
                    if arrays[x][1] != 6 or arrays[x][2] != nc or x in used: continue
                    k = ints(x)
                    if min(k) < 0 or max(k) >= n: continue
                    corners.append((role, a, w, x)); used |= {a, x}
                elif n == nc: corners.append((role, a, w, None)); used.add(a)
                elif n == nv: verts.append((role, a, w)); used.add(a)
        if len(verts) <= 256 and len(corners) <= 256: yield verts, (F, len(ends) - 1), corners

def _fbx_split(raw):
    """Take a binary FBX file apart: (the arrays, each as _fbx_arrays has it but with its unpacked bytes in place of the
    position, its method and its position and size in the file; the file with node sizes, or as it is; flags)."""
    arrays = []; places = []; room = scene_limit(len(raw)) - len(raw)
    for name, ty, n, packed, q, size, geo, layer in _fbx_arrays(raw):
        want = n * MESH_SIZES[ty]; how = 0
        if n < 4 or (not packed and size != want): continue
        b = raw[q:q + size]
        if packed:
            if want - size > room or size < 16 or b[:2] not in ZLIB_HEADS: continue
            d = zlib.decompressobj(); z = b
            try: b = d.decompress(z, want + 1)
            except zlib.error: continue
            if len(b) != want or not d.eof or d.unused_data: continue
            how = _native.deflate_find(b, z[2:-4])
            if not how: continue
            how |= ZLIB_HEADS.index(z[:2]) << 6; room -= max(0, want - size)
        if len(places) >= len(raw) // 32: break           # (the decoder takes one part per 16 bytes)
        arrays.append((name, ty, n, packed, b, want, geo, layer)); places.append((how, q, size))
    sizes = _fbx_sizes(raw, False)
    if sizes is not None and _fbx_sizes(sizes, True) != raw: sizes = None
    return arrays, places, raw if sizes is None else bytes(sizes), 0 if sizes is None else SCENE_FBX

def _fbx_image(raw, arrays, places, plain, meshes):
    """The image, the layout and the table of parts. Arrays of meshes share one stream, others that have the same name
    and type form one table each."""
    stream = {}; tables = {}
    for verts, faces, corners in meshes:
        for i in (faces[0], *(a[1] for a in verts), *itertools.chain(*(a[1::2] for a in corners))): stream[i] = 1
    for i, (name, ty, n, *_) in enumerate(arrays):
        if i in stream: continue
        w = 1
        if name in (b"Matrix", b"Transform", b"TransformLink", b"TransformAssociateModel") and n == 16: name = b"Matrix"; w = 16
        elif name in (b"Vertices", b"Normals", b"Tangents", b"Binormals") and n % 3 == 0: w = 3
        elif name == b"UV" and n % 2 == 0: w = 2
        elif name.startswith(b"KeyAttrData") and n % 4 == 0: w = 4
        tables.setdefault((name, ty, w), []).append(i)
    for k, v in enumerate(tables.values()):
        if k < 254:                                        # (more kinds of array than that: the others stay in the rest)
            for i in v: stream[i] = k + 2
    parts = []; image = [bytearray() for _ in range(256)]; where = {}; done = 0
    def keep(end):
        nonlocal done
        if end > done: parts.append((0, 0, end - done, 0)); image[0].extend(plain[done:end]); done = end
    for i, (how, q, size) in enumerate(places):
        if i not in stream: continue
        keep(q); s = stream[i]; b = arrays[i][4]; where[i] = len(image[s]); image[s] += b; parts.append((how, s, len(b), size if how else 0)); done = q + size
    keep(len(raw)); start = [0, *itertools.accumulate(map(len, image))]; words = []; end = 0
    def place(i, size):                                    # where array i is: a number that stands for "after the last one", if it is there
        nonlocal end
        p = start[stream[i]] + where[i]; last = end; end = p + size
        return 0xffffffff if p == last else p
    def put(role, i, w, index=0):
        ty = arrays[i][1]; fine = ty == 1 and role in (ROLE_NRM, ROLE_TAN, ROLE_BIN)
        words.extend((role | ty << 8 | index << 13 | fine << 14, w, arrays[i][2] // w, place(i, arrays[i][5]), 0, 1))
    for verts, (F, nf), corners in meshes:
        words += (1, len(verts), len(corners), 1)
        for a in verts: put(*a)
        words += (6 | 1 << 5, 0, nf, place(F, arrays[F][5]), 0)
        for role, i, w, index in corners:
            put(role, i, w, index is not None)
            if index is not None: put(ROLE_GEN, index, 1)
    for k, ((name, ty, w), v) in enumerate(tables.items()):
        if k >= 254: break
        size = sum(arrays[i][5] for i in v); role = ROLE_TRK if name == b"KeyValueFloat" and ty < 2 else ROLE_GEN
        words += (0, role | ty << 8, w, size // (w * MESH_SIZES[ty]), place(v[0], size), 0, 1)
    table = b"".join(struct.pack(f"<{len(parts)}{c}", *x) for c, x in zip("BBII", zip(*parts)))
    return b"".join(image), struct.pack(f"<{len(words)}I", *words), table

def _encode_scene_chunk(raw, coder, filt, level, what, arrays, meshes, flags, images, model=1):
    """Encode raw with vulp-scene, or as an ordinary chunk of `coder` if that does not pay off. images: (image, layout, table
    of parts), best first; the first one that vulp-mesh takes counts."""
    fid, fp, info = route(raw, None, CODER_LZ) if filt is None else (*filt, {"why": "forced (--filter)"})
    other = _encode_chunk(raw, coder, fid, fp, level, info); made = None
    for image, layout, table in images:
        made = _native.mesh_encode(image, layout) if len(layout) <= len(image) + 1024 else None
        if made is not None: break
    else: return (*other[:5], {**(other[5] or {}), "why": f"{what} model that vulp-scene does not take; {(other[5] or {}).get('why', '')}"})
    body, rest = made; cid, cparams, packed = _encode_chunk(rest + layout + table, coder, 0, b"", level)[2:5]
    payload = SCENE_HEAD.pack(len(image), len(rest), len(layout), len(table) // SCENE_PART, flags) + MF_STREAM.pack(cid, len(cparams), len(packed)) + cparams + packed + body
    sizes = f"vulp-scene {len(payload)} B ({arrays}, {meshes} meshes, {len(rest)} B left to {CODERS[coder].name}), {CODERS[other[2]].name} {len(other[4])} B"
    if _mesh_wins(payload, other): return 0, b"", CODER_SCENE, bytes((model,)), payload, {"why": f"{what} model; {sizes}: kept vulp-scene"}
    return (*other[:5], {**(other[5] or {}), "why": f"{what} model, but {sizes}; {(other[5] or {}).get('why', '')}"})

def _encode_fbx_chunk(raw, coder, filt, level):
    """Encode a binary FBX file with vulp-scene, or as an ordinary chunk of `coder` if that does not pay off. A pure worker
    operation like _encode_chunk."""
    raw = bytes(raw); arrays, places, plain, flags = _fbx_split(raw); meshes = list(_fbx_meshes(arrays))
    return _encode_scene_chunk(raw, coder, filt, level, "FBX", f"{len(arrays)} arrays", len(meshes), flags,
                               (_fbx_image(raw, arrays, places, plain, m) for m in ((meshes, []) if meshes else ([],))))

def is_glb(path, head) -> bool:
    """A GLB file (binary glTF 2), by its name and its first bytes."""
    return str(path).lower().endswith((".glb", ".vrm")) and bytes(head[:8]) == b"glTF\2\0\0\0"

GLB_JSON = 1 << 23                            # a longer JSON part is not read (Python needs up to 24 bytes of memory for each of its bytes)
GLB_TYPES = {5120: 2, 5121: 3, 5122: 4, 5123: 5, 5125: 7, 5126: 0}       # glTF component type -> number type of a layout
GLB_ORDER = {"NORMAL": 0, "TEXCOORD": 1, "TANGENT": 2, "COLOR": 3, "JOINTS": 4, "WEIGHTS": 5}
GLB_WIDTH = {"SCALAR": 1, "VEC2": 2, "VEC3": 3, "VEC4": 4, "MAT2": 4, "MAT3": 9, "MAT4": 16}

def _glb_arrays(raw):
    """What the JSON part of a GLB file says: (meshes, each as (vertex arrays, face lists), tables). An array is (role, number
    type, numbers per row, rows, offset, step). Anything odd is left out. No byte is in two arrays."""
    if len(raw) < 28 or raw[16:20] != b"JSON": return [], []
    size = int.from_bytes(raw[12:16], "little"); base = 28 + size
    if base > len(raw) or size > GLB_JSON: return [], []
    try: doc = json.loads(raw[20:20 + size])
    except (ValueError, RecursionError): return [], []
    used = bytearray(len(raw)); work = 8 * len(raw) + (1 << 20); found = {}; meshes = []; tables = []
    def sub(d, k, kind):                                   # d[k] if it is of that kind, else an empty one
        v = d.get(k) if isinstance(d, dict) else None
        return v if isinstance(v, kind) and not isinstance(v, bool) else kind()
    views = sub(doc, "bufferViews", list); accessors = sub(doc, "accessors", list)
    def nth(v, i): return v[i] if isinstance(i, int) and not isinstance(i, bool) and 0 <= i < len(v) and isinstance(v[i], dict) else None
    def get(i, role=ROLE_GEN, rows=0):                     # accessor i as an array, if it was not taken yet
        nonlocal work
        a = nth(accessors, i)
        if a is None or i in found or "sparse" in a: return None
        v = nth(views, a.get("bufferView")); ty = GLB_TYPES.get(sub(a, "componentType", int)); nc = GLB_WIDTH.get(sub(a, "type", str)); n = sub(a, "count", int)
        if v is None or ty is None or nc is None or not 0 < n <= len(raw) or (rows and n != rows) or v.get("buffer", 0) != 0 or "EXT_meshopt_compression" in sub(v, "extensions", dict): return None
        s = MESH_SIZES[ty]; row = nc * s; step = sub(v, "byteStride", int) or row; o = base + sub(v, "byteOffset", int) + sub(a, "byteOffset", int); end = o + (n - 1) * step + row
        if (nc == 9 and s < 4) or (nc == 4 and a["type"] == "MAT2" and s < 2) or not row <= step <= 65536 or o < base or end > len(raw): return None
        work -= row * n
        if work < 0: return None
        if step == row:
            if used.find(1, o, end) >= 0: return None
            used[o:end] = b"\1" * (end - o)
        else:
            if any(used[o + k:end:step].find(1) >= 0 for k in range(row)): return None
            for k in range(row): used[o + k:end:step] = b"\1" * n
        if (role in (ROLE_POS, ROLE_NRM) and nc != 3) or (role in (ROLE_POS, ROLE_TRK) and ty) or (role == ROLE_TAN and nc not in (3, 4)) or ty > 5: role = ROLE_GEN
        found[i] = role, ty, nc, n, o, step
        return found[i]
    groups = {}
    for m in sub(doc, "meshes", list):
        for p in sub(m, "primitives", list):
            at = sub(p, "attributes", dict)
            if isinstance(at.get("POSITION"), int) and "KHR_draco_mesh_compression" not in sub(p, "extensions", dict): groups.setdefault(at["POSITION"], []).append(p)
    for pos, prims in groups.items():
        a = get(pos, ROLE_POS)
        if a is None: continue
        verts = [a]; faces = []; nv = a[3]
        for p in prims:
            x = get(p.get("indices"))
            if x is None: continue
            _, ty, nc, n, o, step = x; s = MESH_SIZES[ty]
            if p.get("mode", 4) == 4 and nc == 1 and n % 3 == 0 and step == s and ty in (3, 5, 7) and max(struct.unpack_from(f"<{n}{'BHI'[s >> 1]}", raw, o)) < nv: faces.append((ty, 3, n // 3, o, 0))
            else: tables.append(("index", x))
        wanted = {(GLB_ORDER.get(k.split("_")[0], 9), k, i) for p in prims for k, i in sub(p, "attributes", dict).items() if isinstance(i, int)}
        for _, name, i in sorted(wanted):
            x = get(i, {"NORMAL": ROLE_NRM, "TEXCOORD": ROLE_UV, "TANGENT": ROLE_TAN, "COLOR": ROLE_COL}.get(name.split("_")[0], ROLE_GEN), nv)
            if x is not None: verts.append(x)
        for p in prims:
            for t in sub(p, "targets", list):
                for k in sorted(t) if isinstance(t, dict) else ():
                    x = get(t[k], ROLE_GEN, nv)
                    if x is not None: verts.append(x)
        if a[0] == ROLE_POS and len(verts) <= 256: meshes.append((verts, faces))
        else: tables += [("vertex", x) for x in verts]; tables += [("index", (ROLE_GEN, f[0], 1, f[2] * 3, f[3], MESH_SIZES[f[0]])) for f in faces]
    for anim in sub(doc, "animations", list):
        path = {c.get("sampler"): sub(sub(c, "target", dict), "path", str) for c in sub(anim, "channels", list) if isinstance(c, dict) and isinstance(c.get("sampler"), int)}
        for i, s in enumerate(sub(anim, "samplers", list)):
            if not isinstance(s, dict): continue
            x = get(s.get("input"), ROLE_TRK)
            if x is not None: tables.append(("time", x))
            x = get(s.get("output"), ROLE_TRK)
            if x is not None: tables.append((path.get(i, ""), (ROLE_QUA, *x[1:]) if path.get(i) == "rotation" and x[2] == 4 and not x[1] else x))
    for i in range(len(accessors)):
        x = get(i)
        if x is not None: tables.append(("", x))
    return meshes, tables

def _glb_image(raw, meshes, tables):
    """The image, the layout and the table of parts, as _fbx_image makes them. Stream 0 is the file without the arrays that
    belong to no mesh; of those, arrays of one kind and type form one stream and one table."""
    groups = {}
    for kind, (role, ty, nc, n, o, step) in tables:
        if step == nc * MESH_SIZES[ty] and n * step >= 16: groups.setdefault((kind, role, ty, nc), []).append((o, n * step))
    groups = {k: sorted(v) for k, v in list(groups.items())[:255]}; cut = sorted((o, size, s) for s, v in enumerate(groups.values(), 1) for o, size in v)
    room = len(raw) // 32                                  # (the decoder takes one part per 16 bytes)
    if 2 * len(cut) > room: groups = {}; cut = []
    parts = []; image = [bytearray() for _ in range(len(groups) + 1)]; done = 0; starts = [0]; gone = [0]
    for o, size, s in cut:
        if o > done: parts.append((0, 0, o - done, 0)); image[0] += raw[done:o]
        parts.append((0, s, size, 0)); image[s] += raw[o:o + size]; done = o + size; starts.append(done); gone.append(gone[-1] + size)
    if len(raw) > done: parts.append((0, 0, len(raw) - done, 0)); image[0] += raw[done:]
    def place(o): return o - gone[bisect.bisect_right(starts, o) - 1]
    words = []
    for verts, faces in meshes:
        words += (1, len(verts), 0, len(faces))
        for role, ty, nc, n, o, step in verts: words += _array(role, ty, False, nc, n, place(o), step)
        for ty, k, n, o, gap in faces: words += (ty, k, n, place(o), gap)
    at = len(image[0])
    for (kind, role, ty, nc), v in groups.items():
        size = sum(x[1] for x in v); words += (0, *_array(role, ty, False, nc, size // (nc * MESH_SIZES[ty]), at, 0)); at += size
    table = b"".join(struct.pack(f"<{len(parts)}{c}", *x) for c, x in zip("BBII", zip(*parts)))
    return b"".join(image), struct.pack(f"<{len(words)}I", *words), table

def _encode_glb_chunk(raw, coder, filt, level):
    """Encode a GLB file with vulp-scene, or as an ordinary chunk of `coder` if that does not pay off. A pure worker
    operation like _encode_chunk."""
    raw = bytes(raw); meshes, tables = _glb_arrays(raw)
    return _encode_scene_chunk(raw, coder, filt, level, "GLB", f"{sum(len(m[0]) + len(m[1]) for m in meshes) + len(tables)} arrays", len(meshes), 0,
                               (_glb_image(raw, m, t) for m, t in ((meshes, tables), ([], tables)) if m or t),
                               2 if any(x[1][0] == ROLE_QUA for x in tables) else 1)

# ---------------------------------------------------------------- writer

class Writer2:
    """Streaming VFA2 writer: never seeks, so it can write to a pipe. Typical use:

        with open(out, "wb") as f:
            w = Writer2(f, chunk_size=1 << 26, solid=True)
            w.add_dir("app", 0o755, mtime); w.add_file("app/a.txt", 0o644, mtime, open("a.txt", "rb"))
            w.close()
    """
    def __init__(self, f, *, chunk_size: int = 1 << 26, solid: bool = False, coder: int = 0, filt=0,
                 level: int = 0, dedup: bool = True, password: Optional[bytes] = None,
                 kdf: Tuple[int, int, int] = (3, 256 * 1024, 4), use_scrypt: bool = False,
                 header_extra: bytes = b"", min_reader: int = 1, required_extra: int = 0, cdc: bool = False,
                 progress: Optional[Callable[[int], None]] = None, executor=None, max_pending: int = 1,
                 base: "Optional[Archive2]" = None, stl: bool = False, obj: bool = False,
                 mf: bool = False, ply: bool = False, fbx: bool = False, glb: bool = False, salt: Optional[bytes] = None):
        """coder: 0 stored, 1 vulp-tans. filt: a filter id, an (id, params) tuple, or None = choose per chunk
        (classify(); needs a real coder). A chunk the coder cannot shrink is stored instead.
        header_extra / min_reader / required_extra exist so tests can write what a future VFA would.
        base: an unlocked archive to append to. Its header and chunks are copied to f unchanged, and what is added
        next follows them; an added path replaces base's entry of that path. f must not be base's own file, and base
        must stay open until close(). Encryption follows base (password and kdf are not used).
        stl: put binary STL files into chunks of their own, coded with vulp-stl where that is smaller (coder must be
        vulp-lz or vulp-cm, which code the rest).
        obj: the same for OBJ files with vulp-obj.
        mf: the same for 3MF files with vulp-3mf.
        ply: the same for binary PLY files with vulp-mesh.
        fbx: the same for binary FBX files with vulp-scene. glb: the same for GLB files.
        salt: the key derivation salt, for CheckpointWriter only; random by default, and it has to be."""
        if ply and coder not in (CODER_LZ, CODER_CM): raise ValueError("ply needs coder vulp-lz or vulp-cm")
        if glb and coder not in (CODER_LZ, CODER_CM): raise ValueError("glb needs coder vulp-lz or vulp-cm")
        if fbx and coder not in (CODER_LZ, CODER_CM): raise ValueError("fbx needs coder vulp-lz or vulp-cm")
        if obj and coder not in (CODER_LZ, CODER_CM): raise ValueError("obj needs coder vulp-lz or vulp-cm")
        if mf and coder not in (CODER_LZ, CODER_CM): raise ValueError("mf needs coder vulp-lz or vulp-cm")
        if stl and coder not in (CODER_LZ, CODER_CM): raise ValueError("stl needs coder vulp-lz or vulp-cm")
        self.stl = stl; self.obj = obj; self.mf = mf; self.ply = ply; self.fbx = fbx; self.glb = glb
        if not (1 << 12) <= chunk_size <= MAX_CHUNK: raise ValueError("chunk_size must be 4 KiB .. 1 GiB")
        if coder not in CODERS or CODERS[coder].encode is None: raise ValueError(f"coder {coder} cannot encode")
        if isinstance(filt, int): filt = (filt, b"")
        # cross-chunk dedup of content-defined segments; off when encrypting (set below). Without the C extension
        # the pure-Python chunker gives the same cuts (slower, ~5 MB/s), so the archive does not depend on it
        self.cdc = bool(dedup) and cdc
        if filt is not None and (filt[0] not in FILTERS or FILTERS[filt[0]].encode is None):
            raise ValueError(f"filter {filt[0]} cannot encode")
        self.routing: List[dict] = []
        self.f, self.cs, self.solid, self.coder, self.filt, self.level, self.dedup = f, chunk_size, solid, coder, filt, level, dedup
        self.progress = progress
        self.executor = executor
        self.max_pending = max(1, int(max_pending))
        self.pending_chunks = collections.deque()  # (chunk index, raw bytes, crc, Future)
        _trace(f"Writer2.__init__: chunk_size={chunk_size} solid={solid} coder={CODERS[coder].name} "
               f"filter={'auto' if filt is None else filt[0]} dedup={self.dedup} cdc={self.cdc} "
               f"workers={'enabled' if executor is not None else 1} pending={self.max_pending}")
        self.pos = 0; self.hasher = hashlib.sha256()
        self.chunks: List[tuple] = []               # (frame_offset, raw_size, raw_crc, coder, filter)
        self.by_hash: Dict[bytes, int] = {}
        self.entries: List[dict] = []
        self.buf = bytearray(); self.pending: List[list] = []      # extents [chunk, off, len] waiting for this chunk
        self.pending_refs: List[list] = []                          # dedup records/references into the current buffer
        self.buf_file_starts: List[int] = []                        # buffer offsets where a file's bytes begin
        self._last_appended = None
        self.seg_index: Dict[bytes, list] = {}                      # segment SHA-256 -> [chunk, offset, length]
        # segments must fit a chunk: below 256 KiB chunks they shrink with it (a quarter of a chunk on average, at
        # least 1 KiB, where an extent's 12 bytes are still worth it). Default chunk sizes keep the constants.
        smax = min(CDC_MAX, chunk_size); smin = max(1 << 10, min(CDC_MIN, smax >> 3))
        self.cdc_params = (smin, min(CDC_AVG_LOG, smax.bit_length() - 3), smax)
        self.dedup_min = min(DEDUP_MIN, smin)
        self.dedup_segments = self.dedup_bytes = 0
        self.data_key = self.index_key = None
        self.base = base
        self.n_base = 0; self.replaced: set = set()                 # base entries; normalized paths added again
        self.base_chunks: Dict[Tuple[int, int], List[int]] = {}     # (raw_size, raw_crc) -> base's chunk indexes
        self.dedup_doc = {"segments": 0, "bytes": 0}                # dedup counters carried over from base
        self.closed = False
        if base is not None:
            self._resume(base)
            return
        req = 0; kdf_id = aead = kp = kt = km = 0
        if password is None: salt = b"\0" * 16
        else:
            req |= RF_ENCRYPTED; aead = AEAD_AESGCM; salt = salt or os.urandom(16)
            if use_scrypt or not vx.HAVE_ARGON2: kdf_id, kt, km, kp = KDF_SCRYPT, 1 << 15, 8, 1
            else: kdf_id, (kt, km, kp) = KDF_ARGON2ID, kdf
            self.data_key, self.index_key = _derive_keys(password, kdf_id, kt, km, kp, salt)
            self.dedup = False      # identical plaintext chunks/segments would otherwise be visible as shared data
            self.cdc = False
        self.header_size = HEADER_SIZE + len(header_extra)
        body = HDR.pack(MAGIC, self.header_size, SPEC_VERSION, min_reader, req | required_extra, 0, kdf_id, aead, kp, 0, kt, km, salt)
        body += header_extra
        self._out(body + struct.pack("<I", crc32(body)))
        _trace(f"Writer2.__init__: wrote {self.header_size}-byte header")

    def _resume(self, base):
        """Start from an existing archive: take over its keys, entries and chunk list, and copy its header and chunk
        frames byte for byte. The copy is also the integrity check: base's own digest must match.

        A reader may ignore optional things it does not know; a writer may not, since they could describe the very
        bytes it is about to change (a recovery record, say). So anything unknown is refused here."""
        if base.entries is None: raise VFAError("Call unlock() before appending.")
        newer = "Refusing to append: the archive has {} this version does not know. Use a newer VFA."
        if base.digest_kind != DIGEST_SHA256: raise VFAError(newer.format(f"digest kind {base.digest_kind}, which"))
        if base.optional_features & ~KNOWN_OPTIONAL:
            raise VFAError(newer.format(f"optional features 0x{base.optional_features & ~KNOWN_OPTIONAL:x}, which"))
        if base.header_size != HEADER_SIZE: raise VFAError(newer.format("header fields"))
        self.header_size = base.header_size
        self.data_key, self.index_key = base.data_key, base.index_key
        if base.encrypted: self.dedup = self.cdc = False
        self.chunks = list(base.chunks)
        self.entries = [{"type": e["entry_type"], "path": e["path"], "mode": e["mode"], "mtime": e["mtime"],
                         "mtime_ns": e["mtime_ns"], "size": e["size"], "meta": e["meta"], "extents": e["extents"]}
                        for e in base.entries]
        self.n_base = len(self.entries)
        # writing the parsed index again must give the same bytes; otherwise it holds something that would be lost
        if self._index_bytes([(t, 0, d) for t, d in base.records.items()]) != base.read_index():
            raise VFAError(newer.format("index data"))
        self.routing = base.routing()
        old = base.routing_doc().get("dedup")
        if isinstance(old, dict):
            for k in self.dedup_doc:
                if type(old.get(k)) is int: self.dedup_doc[k] = old[k]
        for i, c in enumerate(self.chunks): self.base_chunks.setdefault((c[1], c[2]), []).append(i)
        pos, end = 0, base.index_off
        while pos < end:
            n = min(1 << 22, end - pos); self._out(base.arc[pos:pos + n]); pos += n
        h = self.hasher.copy(); h.update(base.arc[end:len(base.arc)])
        if h.digest() != base.digest: raise VFAError("Refusing to append: archive integrity check FAILED")
        _trace(f"Writer2._resume: copied {self.pos} bytes, {len(self.chunks)} chunks, {self.n_base} entries")

    def _in_base(self, raw) -> Optional[int]:
        """The base chunk with exactly these bytes, if any: found by size and CRC32, then decoded and compared."""
        if not self.dedup or not self.base_chunks: return None
        for i in self.base_chunks.get((len(raw), crc32(raw)), ()):
            try:
                if self.base._decode_chunk(i) == raw: return i
            except VFAError: pass                        # e.g. a newer coder: not comparable, so store the data again
        return None

    def _drop_replaced(self):
        """Remove base's entries for paths that were added again. A hardlink to such a file becomes a file of its own
        with the same extents: it keeps its content instead of following the path to the new version."""
        if not self.replaced: return
        files = {}; keep = []
        for e in self.entries[:self.n_base]:
            k = vx._norm(e["path"])
            if k not in self.replaced: keep.append(e)
            elif e["type"] == ET_FILE: files[k] = e
        for e in keep:
            if e["type"] != ET_HARDLINK: continue
            try: meta = json.loads(e["meta"].decode("utf-8")); target = files.get(vx._norm(meta["hardlink_to"]))
            except (ValueError, KeyError, TypeError, AttributeError): continue
            if target is None: continue
            del meta["hardlink_to"]
            e.update(type=ET_FILE, size=target["size"], extents=target["extents"],
                     meta=json.dumps(meta, ensure_ascii=False).encode("utf-8") if meta else b"")
        self.entries[:self.n_base] = keep; self.n_base = len(keep)

    def _out(self, b):
        self.f.write(b); self.hasher.update(b); self.pos += len(b)

    def _frame(self, magic, coder, filt, params, payload, raw_size, raw_crc, key) -> int:
        """Write one frame; returns its offset."""
        off = self.pos
        flags = FF_ENCRYPTED if key is not None else 0
        nonce = os.urandom(NONCE_LEN) if key is not None else b""
        size = len(payload) + (16 if key is not None else 0)
        if size > 0xFFFFFFFF: raise VFAError("frame payload exceeds 4 GiB")
        hdr = FRAME.pack(magic, coder, filt, flags, 0, len(params), raw_size, size, raw_crc)
        hdr += struct.pack("<I", crc32(hdr))
        if key is not None:
            payload = _aesgcm(key).encrypt(nonce, bytes(payload), hdr + nonce + params)   # header is authenticated
        self._out(hdr + nonce + params); self._out(payload)
        _trace(f"Writer2._frame: {magic.decode(errors='replace')} offset={off} raw={raw_size} stored={len(payload)} "
               f"coder={CODERS.get(coder, Codec(coder, str(coder))).name} filter={filt} encrypted={key is not None}")
        return off

    def _write_encoded(self, idx, raw, raw_crc, result):
        fid, fparams, coder, cparams, payload, info = result
        params = struct.pack("<H", len(fparams)) + fparams + cparams if (fparams or cparams) else b""
        off = self._frame(CHUNK_MAGIC, coder, fid, params, payload, len(raw), raw_crc, self.data_key)
        self.chunks[idx] = (off, len(raw), raw_crc, coder, fid)
        if info is not None:
            self.routing.append({"chunk": idx, "filter": filter_label(fid, fparams), "coder": CODERS[coder].name,
                                 "raw": len(raw), "stored": len(payload), **info})
            _trace(f"Writer2._flush: chunk index={idx} route={CODERS[coder].name}/{filter_label(fid, fparams)} "
                   f"raw={len(raw)} stored={len(payload)} why={info.get('why', '-')}")

    def _drain_one(self):
        idx, raw, raw_crc, future = self.pending_chunks.popleft()
        self._write_encoded(idx, raw, raw_crc, future.result())

    def _flush(self):
        if not self.buf and not self.pending: return
        _trace(f"Writer2._flush: preparing chunk raw={len(self.buf)} pending_extents={len(self.pending)} "
               f"pending_refs={len(self.pending_refs)}")
        raw = bytes(self.buf); self.buf = bytearray()
        # file boundaries inside this chunk (dedup references split a file's stored bytes into several extents, but
        # those bytes are still one contiguous run per file, so units follow files, not extents)
        starts = sorted(set(self.buf_file_starts) | {0}); ends = starts[1:] + [len(raw)]
        self.piece_bounds = [(a, b - a) for a, b in zip(starts, ends) if b > a]
        self.buf_file_starts = []
        idx = self._chunk(raw)
        for ext in self.pending: ext[0] = idx
        for ext in self.pending_refs: ext[0] = idx      # dedup references into this chunk, and its segment records
        self.pending = []; self.pending_refs = []

    def _chunk(self, raw, mesh=None) -> int:
        """Write raw as a chunk, unless it is stored already; returns its index. mesh: (function, arguments) for a
        chunk with a mesh coder of its own: _encode_stl_chunk, _encode_obj_chunk, _encode_3mf_chunk, _encode_ply_chunk,
        _encode_fbx_chunk or _encode_glb_chunk."""
        h = hashlib.sha256(raw).digest() if self.dedup else None
        if h is not None and h in self.by_hash:
            idx = self.by_hash[h]
            _trace(f"Writer2._flush: reusing identical chunk index={idx} raw={len(raw)}")
        elif (idx := self._in_base(raw)) is not None:
            self.by_hash[h] = idx
            _trace(f"Writer2._flush: reusing chunk index={idx} of the archive being appended to, raw={len(raw)}")
        else:
            coder = self.coder; info = None
            if mesh is not None: fid = 0; job = (mesh[0], raw, *mesh[1:], coder, self.filt, self.level)
            # vulp-cm picks its filter the way vulp-lz does (BCJ, for one, helps both the same way)
            elif self.filt is None and coder != 0:
                fid, fp, info = route(raw, self.piece_bounds, CODER_LZ if coder == CODER_CM else coder)
            elif self.filt is None: fid, fp = 0, b""
            else: fid, fp = self.filt; info = {"why": "forced (--filter)"} if coder != 0 else None
            if mesh is None: job = (_encode_chunk, raw, coder, fid, fp, self.level, info)
            raw_crc = crc32(raw)
            idx = len(self.chunks)
            self.chunks.append((0, len(raw), raw_crc, coder, fid))
            if self.executor is None:
                self._write_encoded(idx, raw, raw_crc, job[0](*job[1:]))
            else:
                future = self.executor.submit(*job)
                self.pending_chunks.append((idx, raw, raw_crc, future))
                if len(self.pending_chunks) >= self.max_pending:
                    self._drain_one()
            if h is not None: self.by_hash[h] = idx
        return idx

    def _entry(self, etype, path, mode, mtime, size=0, meta=None, mtime_ns=None):
        """mtime in seconds (int/float), or exact integer nanoseconds via mtime_ns."""
        if mtime_ns is not None: sec, ns = divmod(int(mtime_ns), 1_000_000_000)
        else: mt = float(mtime); sec = int(mt // 1); ns = int(round((mt - sec) * 1e9)) % 1_000_000_000
        e = {"type": etype, "path": path.replace("\\", "/"), "mode": mode & 0xFFFFFFFF, "mtime": sec, "mtime_ns": ns,
             "size": size, "meta": meta or b"", "extents": []}
        self.entries.append(e)
        if self.base is not None: self.replaced.add(vx._norm(e["path"]))
        kind = ET_NAMES[etype] if isinstance(etype, int) and 0 <= etype < len(ET_NAMES) else str(etype)
        _trace(f"Writer2._entry: recorded {kind} {e['path']}")
        return e

    def add_dir(self, path, mode=0o755, mtime=0, meta=None, mtime_ns=None):
        self._entry(ET_DIR, path, mode, mtime, 0, meta, mtime_ns)

    def add_link(self, path, hard: bool, mode=0o777, mtime=0, meta=None, mtime_ns=None):
        self._entry(ET_HARDLINK if hard else ET_SYMLINK, path, mode, mtime, 0, meta, mtime_ns)

    def _append(self, e, mv):
        """Append file bytes to the current chunk buffer, flushing full chunks."""
        if e is not self._last_appended:
            self._last_appended = e; self.buf_file_starts.append(len(self.buf))
        while len(mv):
            take = min(self.cs - len(self.buf), len(mv))
            cur = e["extents"][-1] if e["extents"] else None
            if cur is not None and cur[0] is None and cur[1] + cur[2] == len(self.buf):
                cur[2] += take                               # same unflushed chunk: grow the extent
            else:
                ext = [None, len(self.buf), take]           # chunk id is filled in by _flush()
                e["extents"].append(ext); self.pending.append(ext)
            self.buf += mv[:take]; mv = mv[take:]; e["size"] += take
            if len(self.buf) == self.cs: self._flush()
            if len(mv) and not self.buf: self.buf_file_starts.append(0)

    def _reference(self, e, loc):
        """Point the file at bytes already stored (dedup): no data is written."""
        cid, off, ln = loc
        cur = e["extents"][-1] if e["extents"] else None
        if cur is not None and cur[0] == cid and cur[1] + cur[2] == off:
            cur[2] += ln                                     # contiguous with the previous extent: grow it
        else:
            ext = [cid, off, ln]; e["extents"].append(ext)
            if cid is None: self.pending_refs.append(ext)   # points into the unflushed buffer
        e["size"] += ln

    def _segment(self, e, seg: memoryview):
        """One content-defined segment: reference an identical earlier one, or store it (and remember where)."""
        n = len(seg)
        if n >= self.dedup_min:
            h = hashlib.sha256(seg).digest()
            loc = self.seg_index.get(h)
            if loc is not None:
                self._reference(e, loc); self.dedup_segments += 1; self.dedup_bytes += n
                return
            if n <= self.cs and len(self.seg_index) < DEDUP_MAX_SEGMENTS:
                if len(self.buf) + n > self.cs: self._flush()   # a segment is never split: start the next chunk
                loc = [None, len(self.buf), n]              # registered before the append: a flush patches it
                self.pending_refs.append(loc); self.seg_index[h] = loc
        self._append(e, seg)

    def _mesh_part(self, e, data, *mesh):
        """One part of an STL file, cut between triangles, or an OBJ file, as a chunk of its own (see _chunk). With --solid the shared chunk being
        filled stays open. A part whose content-defined segments are mostly stored already is deduplicated instead
        (a part stored already as a whole needs no segments: _chunk finds it)."""
        segs = []
        if self.cdc:
            mv = memoryview(data); start = 0; known = 0
            for end in _native.cdc(data, *self.cdc_params):
                n = end - start; h = hashlib.sha256(mv[start:end]).digest() if n >= self.dedup_min else None
                segs.append((h, start, n)); start = end
                if h in self.seg_index: known += n
            if known * 2 >= len(data) and hashlib.sha256(data).digest() not in self.by_hash:
                for _, off, n in segs: self._segment(e, mv[off:off + n])
                return
        idx = self._chunk(data, mesh)
        e["extents"].append([idx, 0, len(data)]); e["size"] += len(data)
        for h, off, n in segs:
            if h is not None and len(self.seg_index) < DEDUP_MAX_SEGMENTS: self.seg_index.setdefault(h, [idx, off, n])

    def _add_stl(self, e, src):
        """If src is a binary STL file, store it as chunks of whole triangles; else read nothing. Whatever is still
        unread afterwards (nothing, unless the file is growing) is left to add_file."""
        if not src.seekable(): return
        start = src.tell(); size = src.seek(0, os.SEEK_END) - start; src.seek(start)
        left = stl_triangles(src.read(STL_HEADER), size); src.seek(start)
        if not left or size < STL_MIN: return
        limit = min(self.cs, STL_CHUNK); prefix = STL_HEADER; tail = size - STL_HEADER - STL_RECORD * left
        while left:
            n = min(left, (limit - prefix) // STL_RECORD); want = prefix + STL_RECORD * n; left -= n
            if not left and want + tail <= limit: want += tail
            data = src.read(want)
            if not data: return
            if len(data) < want: left = 0; n = min(n, max(0, len(data) - prefix) // STL_RECORD)    # the file shrank
            self._mesh_part(e, data, _encode_stl_chunk, min(prefix, len(data)), n)
            if self.progress: self.progress(len(data))
            prefix = 0

    def _add_whole(self, e, src, is_mesh, limit, encode):
        """If src is a file for which is_mesh(path, first 4 KiB), store it as one chunk made by encode; else read
        nothing. As in _add_stl, a file that grows while it is read is finished by add_file."""
        if not src.seekable(): return
        start = src.tell(); size = src.seek(0, os.SEEK_END) - start; src.seek(start)
        if not (OBJ_SOLID_MIN if self.solid else OBJ_MIN) <= size <= min(self.cs, limit): return
        head = src.read(1 << 12); src.seek(start)
        if not is_mesh(e["path"], head): return
        data = src.read(size)
        if not data: return
        self._mesh_part(e, data, encode)
        if self.progress: self.progress(len(data))

    def add_file(self, path, mode, mtime, src, meta=None, piece: int = 1 << 20, mtime_ns=None) -> int:
        """src: a binary file object or bytes. Returns the number of bytes stored."""
        _trace(f"Writer2.add_file: reading {path} solid={self.solid} cdc={self.cdc}")
        e = self._entry(ET_FILE, path, mode, mtime, 0, meta, mtime_ns)
        progress = self.progress
        if not self.solid and self.buf: self._flush()          # non-solid: every file starts a new chunk
        if isinstance(src, (bytes, bytearray, memoryview)): src = io.BytesIO(bytes(src))
        if self.stl: self._add_stl(e, src)
        if self.obj: self._add_whole(e, src, is_obj, OBJ_CHUNK, _encode_obj_chunk)
        if self.mf: self._add_whole(e, src, is_3mf, MF_CHUNK, _encode_3mf_chunk)
        if self.ply: self._add_whole(e, src, is_ply, MESH_CHUNK, _encode_ply_chunk)
        if self.fbx: self._add_whole(e, src, is_fbx, MESH_CHUNK, _encode_fbx_chunk)
        if self.glb: self._add_whole(e, src, is_glb, MESH_CHUNK, _encode_glb_chunk)
        if not self.cdc:
            while True:
                b = src.read(piece)
                if not b: break
                self._append(e, memoryview(b))
                if progress: progress(len(b))
        else:
            # content-defined segments (cut points depend only on content, so shifted copies still line up);
            # the last segment of each read is carried over, since its end is the read size, not content
            carry = b""
            while True:
                b = src.read(CDC_READ)
                data = carry + b if carry else b
                if not data: break
                cuts = _native.cdc(data, *self.cdc_params)
                mv = memoryview(data); start = 0
                last = len(cuts) if not b else len(cuts) - 1
                for end in cuts[:last]:
                    self._segment(e, mv[start:end]); start = end
                if progress: progress(len(b))
                carry = bytes(mv[start:]) if b else b""
                if not b: break
        if not self.solid: self._flush()
        _trace(f"Writer2.add_file: finished {e['path']} size={e['size']} extents={len(e['extents'])}")
        return e["size"]

    def _index_bytes(self, records=()) -> bytes:
        out = bytearray(INDEX_TAG); out += struct.pack("<I", len(self.chunks))
        for c in self.chunks: out += IX_CHUNK.pack(*c)
        out += struct.pack("<I", len(self.entries))
        for e in self.entries:
            p = e["path"].encode("utf-8")
            out += struct.pack("<BBH", e["type"], 0, len(p)) + p
            out += struct.pack("<IqIQI", e["mode"], e["mtime"], e["mtime_ns"], e["size"], len(e["meta"])) + e["meta"]
            out += struct.pack("<I", len(e["extents"]))
            for ch, off, ln in e["extents"]: out += IX_EXTENT.pack(ch, off, ln)
        out += struct.pack("<I", len(records))
        for rtype, rflags, data in records: out += struct.pack("<HHI", rtype, rflags, len(data)) + data
        return bytes(out)

    def close(self, records=()):
        """Flush the last chunk, write index + footer. records: extra (type, flags, data) index records."""
        if self.closed: return
        _trace(f"Writer2.close: finalizing {len(self.entries)} entries and {len(self.chunks)} chunks")
        self._flush()
        while self.pending_chunks:
            self._drain_one()
        self._drop_replaced()
        if self.routing:                     # non-critical: readers that do not know it skip it
            doc = {"v": 1, "chunks": self.routing}
            if self.cdc or any(self.dedup_doc.values()):
                doc["dedup"] = {"segments": self.dedup_doc["segments"] + self.dedup_segments,
                                "bytes": self.dedup_doc["bytes"] + self.dedup_bytes}
            rt = json.dumps(doc, separators=(",", ":"), sort_keys=True).encode("utf-8")
            records = [(XR_ROUTING, 0, rt), *records]
        raw = self._index_bytes(records)
        off = self._frame(INDEX_MAGIC, 0, 0, b"", raw, len(raw), crc32(raw), self.index_key)
        idx_len = self.pos - off
        archive_len = self.pos + FOOTER_SIZE
        digest = self.hasher.digest()
        body = FOOT.pack(off, idx_len, archive_len, DIGEST_SHA256, digest)
        self.f.write(body + struct.pack("<I", crc32(body)) + END_MAGIC)
        self.pos += FOOTER_SIZE; self.closed = True
        _trace(f"Writer2.close: wrote index={len(raw)} bytes archive={self.pos} bytes")

# ---------------------------------------------------------------- checkpoint and restart (VFA2.md, "Checkpoint and restart")

CP_STORE, CP_LOG, CP_NEW = ".checkpoint", ".checkpoint-log", ".checkpoint-new"     # added to the archive's name
CP_MAGIC = b"VFA2CKP1"
CP_REC = struct.Struct("<II")                # record length, CRC32
CP_SYNC = 30                                 # seconds between flushes to the disk itself (for power cuts)
CP_OPTIONS = {"coder": "--method", "filt": "--filter", "level": "--level", "chunk_size": "--chunk-exp", "solid": "--solid",
              "dedup": "--no-dedup", "cdc": "--no-dedup", "stl": "--stl", "obj": "--obj", "mf": "--3mf", "ply": "--ply", "fbx": "--fbx", "glb": "--glb"}

def _lock_file(f) -> bool:
    """Take a lock on f that ends with this process; False if another process has it."""
    try:
        if os.name == "nt":
            import msvcrt
            pos = f.tell(); f.seek(1 << 30)                 # Windows locks are mandatory: lock a byte nobody reads
            try: msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            finally: f.seek(pos)
        else:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except (BlockingIOError, PermissionError): return False
    except OSError: return True                             # a file system without locks: better no lock than no archive

class CheckpointWriter(Writer2):
    """Writer2 that can go on after an interruption. Finished chunks are kept in OUT.checkpoint, and OUT.checkpoint-log
    says what each of them holds. Given the same input again, it goes through all of it as if for the first time, but
    takes every chunk whose exact bytes it has from there instead of compressing them. So nothing is assumed about the
    input: a file that changed in between simply gives chunks that are not there yet.

        w = CheckpointWriter("out.vfa", ...the options of Writer2...); w.add_file(...); w.close(); w.commit()

    OUT itself is only touched by commit(). release() lets go of the files and keeps them for the next time."""
    def __init__(self, out: str, *, password: Optional[bytes] = None, **kw):
        if kw.get("base") is not None: raise ValueError("a checkpoint cannot append")
        self.out = out; self.store = self.log = None
        self.saved: Dict[str, collections.deque] = {}       # SHA-256 of a chunk's original bytes -> its records
        self.frames: List[Tuple[int, int]] = []             # where each chunk's frame is in the store: offset, length
        self.shas: Dict[int, str] = {}                      # chunk index -> SHA-256 of its original bytes
        self.n_saved = self.reused = self.reused_bytes = self.damaged = 0
        self.store_end = 0; self.seq = 0; self.frame_hash = None; self.key = None; self.copied = False; self.synced = time.monotonic()
        try: self._open(password, kw)
        except BaseException: self.release(); raise

    @staticmethod
    def _open_private(path, flags=0):
        """Open or create a file that only its owner can read: whoever may not read the archive may not read its parts. So a
        link that somebody put there is not followed."""
        if os.path.islink(path): raise VFAError(f"{path} is a link, not a VFA checkpoint; move it away first.")
        return os.fdopen(os.open(path, os.O_RDWR | os.O_CREAT | flags | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0), 0o600), "r+b")

    def _open(self, password, kw):
        opened = self._open_private; self.log = opened(self.out + CP_LOG)
        mine = _lock_file(self.log)
        try: mine = mine and os.path.samestat(os.stat(self.out + CP_LOG), os.fstat(self.log.fileno()))
        except FileNotFoundError: mine = False              # the other process finished just now and deleted it
        if not mine: raise VFAError(f"Another process is creating {self.out} at this moment.")
        self.store = opened(self.out + CP_STORE)
        head = self.store.read(HEADER_SIZE); log = self.log.read()
        if log[:len(CP_MAGIC)] != CP_MAGIC[:len(log)]: raise VFAError(f"{self.out + CP_LOG} is not a VFA checkpoint; move it away first.")
        if head[:4] != MAGIC[:len(head)]: raise VFAError(f"{self.out + CP_STORE} is not a VFA checkpoint; move it away first.")
        bodies = self._records(log); going_on = len(head) == HEADER_SIZE and bool(bodies); salt = None
        # without a log, a store holds no more than a header
        if not log and os.fstat(self.store.fileno()).st_size > HEADER_SIZE:
            raise VFAError(f"{self.out + CP_STORE} has no {CP_LOG} file with it, so it cannot be continued; move it away first.")
        stale = os.path.lexists(self.out + CP_NEW); foreign = f"{self.out + CP_NEW} does not belong to this checkpoint; move it away first."
        if stale and not going_on: raise VFAError(foreign)
        again = f"Use the same options again, or delete {self.out + CP_STORE} and {self.out + CP_LOG} to start over."
        if going_on:
            encrypted = bool(HDR.unpack(head[:HDR.size])[4] & RF_ENCRYPTED)
            if encrypted != (password is not None):
                raise VFAError(f"The interrupted archive was started {'with' if encrypted else 'without'} a password. {again}")
            if encrypted: salt = HDR.unpack(head[:HDR.size])[12]
        header = []; self._out = header.append              # the header goes to the store below, if it is not there yet
        try: super().__init__(self.store, password=password, salt=salt, **kw)
        finally: del self._out
        header = header[0]
        if going_on and header != head:
            raise VFAError(f"The interrupted archive was started by another version of VFA or with other --kdf options. {again}")
        if self.index_key is not None:                      # the log is encrypted too: it says what the chunks hold
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF
            self.key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"VFA2 checkpoint v1").derive(self.index_key)
        filt = None if self.filt is None else [self.filt[0], bytes(self.filt[1]).hex()]
        settings = {"api": NATIVE_API, **{k: filt if k == "filt" else getattr(self, "cs" if k == "chunk_size" else k) for k in CP_OPTIONS}}
        self.hasher.update(header); self.pos = self.store_end = len(header)
        if not going_on:
            self.store.seek(0); self.store.truncate(); self.store.write(header); self._sync(self.store)
            self.log.seek(0); self.log.truncate(); self.log.write(CP_MAGIC); self._record(settings); self._sync(self.log)
            return
        before = self._unpack(bodies[0], 0)
        if before is None: raise VFAError("Wrong password for the interrupted archive, or its checkpoint is damaged. "
                                          f"(To start over, delete {self.out + CP_STORE} and {self.out + CP_LOG}.)", code=5)
        other = sorted({CP_OPTIONS.get(k, "the VFA version") for k in settings if before.get(k) != settings[k]})
        if other: raise VFAError(f"The interrupted archive was started with other options ({', '.join(other)}). {again}")
        size = self.store.seek(0, os.SEEK_END); good = len(CP_MAGIC) + CP_REC.size + len(bodies[0]); self.seq = 1
        for body in bodies[1:]:
            r = self._unpack(body, self.seq)
            if r is None: break
            good += CP_REC.size + len(body); self.seq += 1
            if "copy" in r: self.copied = True; continue
            if r["off"] + r["len"] > size: continue         # a power cut: the log reached the disk, the chunk did not
            self.saved.setdefault(r["raw"], collections.deque()).append(r)
            self.store_end = max(self.store_end, r["off"] + r["len"]); self.n_saved += 1
        if stale:
            if not self.copied: raise VFAError(foreign)
            os.remove(self.out + CP_NEW)                    # a copy that was not finished
        self.log.seek(good); self.log.truncate(); self.store.seek(self.store_end); self.store.truncate()
        _trace(f"CheckpointWriter: {self.n_saved} chunks saved, {self.store_end} bytes")

    # -- the log: magic, then records: length, CRC32, JSON (encrypted archives: nonce, AES-GCM of it) --
    @staticmethod
    def _records(log: bytes) -> List[bytes]:
        """The bodies of the intact records; the first torn one ends the log."""
        out = []; pos = len(CP_MAGIC)
        while pos + CP_REC.size <= len(log):
            n, crc = CP_REC.unpack_from(log, pos); pos += CP_REC.size; body = log[pos:pos + n]; pos += n
            if not n or len(body) < n or crc32(body) != crc: break
            out.append(body)
        return out

    def _unpack(self, body: bytes, seq: int) -> Optional[dict]:
        """The record, or None if it is not one that this class writes."""
        if self.key is not None:
            try: body = _aesgcm(self.key).decrypt(body[:NONCE_LEN], body[NONCE_LEN:], struct.pack("<Q", seq))
            except Exception: return None
        try: r = json.loads(body.decode("utf-8"))
        except (ValueError, RecursionError): return None
        if not isinstance(r, dict): return None
        if seq and "copy" not in r and not (type(r.get("off")) is int and type(r.get("len")) is int and r["off"] >= HEADER_SIZE and r["len"] >= FRAME_SIZE
                                            and isinstance(r.get("raw"), str) and isinstance(r.get("info"), (dict, type(None)))): return None
        return r

    def _record(self, doc: dict):
        body = json.dumps(doc, separators=(",", ":")).encode("utf-8")
        if self.key is not None:
            nonce = os.urandom(NONCE_LEN); body = nonce + _aesgcm(self.key).encrypt(nonce, body, struct.pack("<Q", self.seq))
        self.log.write(CP_REC.pack(len(body), crc32(body)) + body); self.log.flush(); self.seq += 1

    @staticmethod
    def _sync(f):
        f.flush(); os.fsync(f.fileno())

    # -- chunks --
    def _out(self, b):
        super()._out(b); self.store_end += len(b)
        if self.frame_hash is not None: self.frame_hash.update(b)

    def _chunk(self, raw, mesh=None) -> int:
        h = hashlib.sha256(raw); idx = None
        if not (self.dedup and h.digest() in self.by_hash): idx = self._from_store(raw, h.hexdigest())
        if idx is None:
            self.shas[len(self.chunks)] = h.hexdigest()
            return super()._chunk(raw, mesh)
        if self.dedup: self.by_hash[h.digest()] = idx
        return idx

    def _from_store(self, raw, sha) -> Optional[int]:
        """Take raw's finished frame from the store, if it is there and intact: the new chunk's index. Each frame is
        taken once, so an encrypted archive never shows that two chunks are equal."""
        recs = self.saved.get(sha)
        while recs:
            r = recs.popleft()
            while self.pending_chunks: self._drain_one()    # the archive's chunks stay in order
            self.store.seek(r["off"]); frame = self.store.read(r["len"]); self.store.seek(self.store_end)
            if hashlib.sha256(frame).hexdigest() != r.get("sha"): self.damaged += 1; continue
            magic, coder, filt, _, _, plen, raw_size, psize, raw_crc = FRAME.unpack(frame[:FRAME.size]); idx = len(self.chunks)
            # the log may be right about the bytes and still name the wrong ones
            if magic != CHUNK_MAGIC or (raw_size, raw_crc) != (len(raw), crc32(raw)) \
                    or len(frame) != FRAME_SIZE + (NONCE_LEN if self.data_key is not None else 0) + plen + psize: self.damaged += 1; continue
            self.chunks.append((self.pos, raw_size, raw_crc, coder, filt)); self.frames.append((r["off"], r["len"]))
            self.hasher.update(frame); self.pos += len(frame); self.reused += 1; self.reused_bytes += raw_size
            if r["info"] is not None: self.routing.append({**r["info"], "chunk": idx})
            return idx
        return None

    def _write_encoded(self, idx, raw, raw_crc, result):
        off = self.store_end; self.frame_hash = hashlib.sha256()
        super()._write_encoded(idx, raw, raw_crc, result)
        sha = self.frame_hash.hexdigest(); self.frame_hash = None
        self.frames.append((off, self.store_end - off)); self.store.flush()
        self._record({"raw": self.shas.pop(idx), "off": off, "len": self.store_end - off, "sha": sha,
                      "info": self.routing[-1] if result[5] is not None else None})
        if time.monotonic() - self.synced > CP_SYNC:
            self._sync(self.store); self._sync(self.log); self.synced = time.monotonic()

    # -- the end --
    def close(self, records=()):
        """Finish the archive, still under its temporary name."""
        if self.closed: return
        self._flush()
        while self.pending_chunks: self._drain_one()
        for (off, _, _, _, _), (at, _) in zip(self.chunks, self.frames):
            if off != at: self._rewrite(); break
        else: self.store.seek(self.pos); self.store.truncate()       # as if it had never been interrupted
        super().close(records)

    def _copy(self, parts, size):
        """Go on in a new file, which starts with these parts (offset, length) of the store; size: what it will need."""
        folder = os.path.dirname(os.path.abspath(self.out)); free = shutil.disk_usage(folder).free
        if free < size: raise VFAError(f"Not enough free space in {folder}: the archive has to be copied once ({size} bytes needed, {free} free). "
                                       "The checkpoint is kept.")
        if not self.copied: self._record({"copy": 1}); self._sync(self.log); self.copied = True      # whose file it is, if we are killed
        self.f = self._open_private(self.out + CP_NEW, os.O_EXCL); h = hashlib.sha256()
        for off, n in parts:
            self.store.seek(off)
            while n:
                b = self.store.read(min(n, 1 << 22))
                if not b: break
                self.f.write(b); h.update(b); n -= len(b)
        return h.digest()

    def _rewrite(self):
        """The store holds chunks that are not needed any more, or not in order: copy the right ones to a new file."""
        if self._copy([(0, self.header_size), *self.frames], self.pos) != self.hasher.digest():
            raise VFAError("The checkpoint changed while it was being used.")

    def detach(self, percent=0):
        """After close(): have the finished archive in a file of its own, f, which may be changed before commit() (by
        recovery data of that percentage, say) without putting the checkpoint at risk."""
        if self.f is self.store: self.store.flush(); self._copy([(0, self.pos)], self.pos + self.pos * percent // 100)

    def commit(self):
        """Put the finished archive in its place, in one step, and remove the checkpoint."""
        made = self.out + (CP_NEW if self.f is not self.store else CP_STORE)
        try: old = os.stat(self.out)
        except FileNotFoundError: old = None
        if os.name == "nt": pass                            # the only mode is read-only: the replacement below fails, and so would going on
        elif old is not None:                               # as if it had been written over
            try: os.chown(made, old.st_uid, old.st_gid)
            except OSError: pass
            shutil.copymode(self.out, made)
        else: mask = os.umask(0o077); os.umask(mask); os.chmod(made, 0o666 & ~mask)
        self._sync(self.f); self.f.close(); self.store.close()      # Windows cannot rename an open file
        os.replace(made, self.out)
        if made != self.out + CP_STORE: os.remove(self.out + CP_STORE)
        # the log last, and while it is locked: once it is free, it may be another process's log
        if os.name != "nt": os.remove(self.out + CP_LOG); self.log.close(); return
        self.log.close()                                    # Windows deletes no open file, so not one in use by another process either
        try: os.remove(self.out + CP_LOG)
        except OSError: pass

    def release(self):
        f = getattr(self, "f", None); new = f is not None and f is not self.store
        for x in (f, self.store):
            try: x.close()
            except (OSError, AttributeError): pass
        if new:
            try: os.remove(self.out + CP_NEW)
            except OSError: pass
        if self.log is not None: self.log.close()           # last: it holds the lock

# ---------------------------------------------------------------- reader

class Archive2(vx.Extractable):
    """Read-only VFA2 archive (plain .vfa, SFX, SFI or Authenticode-signed). Same interface as vfa_extract.Container:
    verify_digest() -> unlock(pw) -> entries / extract() / iter_entry() / test()."""
    format = "VFA2"

    def __init__(self, path: str):
        _trace(f"Archive2.__init__: opening {path}")
        self.path = path
        self._f = open(path, "rb")
        try:
            self.size = os.fstat(self._f.fileno()).st_size
            self.buf = vx._FileView(self._f, 0, self.size)
            self.entries = None; self.chunks: List[tuple] = []; self._cache = collections.OrderedDict()
            self._read_lock = threading.Lock()  # _FileView uses one seekable handle; decode happens after the read
            self.data_key = self.index_key = None
            self._locate()
        except Exception:
            self._f.close(); raise

    def close(self):
        _trace(f"Archive2.close: closing {self.path}")
        try: self._f.close()
        except Exception: pass
    def __enter__(self): return self
    def __exit__(self, *a): self.close()

    # -- locate --
    def _locate(self):
        _trace("Archive2._locate: locating footer and archive body")
        E = vx.effective_end(self.buf, self.size)
        if E < HEADER_SIZE + FOOTER_SIZE: raise VFAError(f"File too small to hold a VFA2 archive (size={self.size}).")
        if self.buf[E - 5:E] != END_MAGIC:
            raise VFAError("VFA2 end magic not found; not a VFA2 archive.")
        fstart = E - FOOTER_SIZE
        body = self.buf[fstart:fstart + FOOT.size]
        if struct.unpack("<I", self.buf[fstart + FOOT.size:fstart + FOOT.size + 4])[0] != crc32(body):
            raise VFAError("Footer failed its CRC32 check (corrupted or truncated archive).")
        self.index_off, self.index_len, archive_len, self.digest_kind, self.digest = FOOT.unpack(body)
        self.arc_start = E - archive_len
        self.footer_pos = fstart
        if archive_len > E or self.arc_start < 0: raise VFAError("Footer archive length is out of range (corrupted archive).")
        self.arc = vx._FileView(self._f, self.arc_start, fstart - self.arc_start)      # header .. end of index frame
        if self.buf[self.arc_start:self.arc_start + 4] != MAGIC:
            raise VFAError("VFA2 header magic not found where the footer says the archive starts (corrupted archive).")
        if self.index_off + self.index_len != len(self.arc) or self.index_off < HEADER_SIZE:
            raise VFAError("Index position in the footer is inconsistent (corrupted archive).")
        self.manifest, self.stub_end = vx.find_manifest(self.buf, self.arc_start)
        # recovery data stands before the archive, and before a manifest; None also if its last packet is damaged
        self.recovery = vfa2_recovery.before(self.buf, self.stub_end, self.buf[fstart:fstart + FOOTER_SIZE])
        if self.recovery is not None: self.stub_end -= self.recovery.size
        self._parse_header()
        _trace(f"Archive2._locate: index_offset={self.index_off} archive_bytes={len(self.arc)}")

    def _parse_header(self):
        _trace("Archive2._parse_header: validating VFA2 header")
        if len(self.arc) < HDR.size + 2: raise VFAError("Header truncated.")
        hsize, = struct.unpack("<H", self.arc[4:6])
        if not HEADER_SIZE <= hsize <= MAX_HEADER_SIZE or hsize > len(self.arc):
            raise VFAError(f"Header size {hsize} is invalid (corrupted archive).")
        raw = self.arc[0:hsize]
        if struct.unpack("<I", raw[hsize - 4:])[0] != crc32(raw[:hsize - 4]):
            raise VFAError("Header failed its CRC32 check (corrupted archive).")
        (_, _, self.spec_version, min_reader, req, opt, kdf_id, aead, kp, _r, kt, km, salt) = HDR.unpack(raw[:HDR.size])
        if min_reader > READER_VERSION:
            raise VFAError(f"Archive needs a VFA2 reader of version {min_reader}; this one is version {READER_VERSION}. Use a newer VFA.")
        if req & ~KNOWN_REQUIRED:
            raise VFAError(f"Archive requires features 0x{req & ~KNOWN_REQUIRED:x} this reader does not understand. Use a newer VFA.")
        self.header_size = hsize; self.optional_features = opt
        self.encrypted = bool(req & RF_ENCRYPTED)
        if self.encrypted and (aead != AEAD_AESGCM or kdf_id not in (KDF_ARGON2ID, KDF_SCRYPT)):
            raise VFAError(f"Unknown encryption (aead {aead}, kdf {kdf_id}); use a newer VFA.")
        self.kdf = (kdf_id, kt, km, kp, salt)
        self.solid = False                     # per-chunk packing is not a global property in VFA2
        self.has_tocx = True                   # every chunk carries a CRC32 (vfa.py prints this)
        self.hash_kind = vx.H_SHA256 if self.digest_kind == DIGEST_SHA256 else self.digest_kind
        self.header = {"format": "VFA2", "version": self.spec_version, "flags": req, "default_method": None, "default_level": None}
        _trace(f"Archive2._parse_header: spec={self.spec_version} encrypted={self.encrypted} header_bytes={self.header_size}")

    def routing_doc(self) -> dict:
        """The ROUTING index record, or {} if the archive has none."""
        data = getattr(self, "records", {}).get(XR_ROUTING)
        if not data: return {}
        try: doc = json.loads(data.decode("utf-8"))
        except ValueError: return {}                        # debug information only: never fail on it
        return doc if isinstance(doc, dict) else {}

    def routing(self) -> List[dict]:
        """Why each chunk got its filter and coder (ROUTING index record), or [] if the archive has none."""
        chunks = self.routing_doc().get("chunks")
        if not isinstance(chunks, list): return []
        return [c for c in chunks if isinstance(c, dict) and type(c.get("chunk")) is int]

    def summary(self) -> str:
        coders = sorted({CODER_NAMES.get(c[3], f"#{c[3]}") for c in self.chunks}) if self.chunks else []
        return f"VFA2 spec {self.spec_version}, {len(self.chunks)} chunk(s), coders: {', '.join(coders) or '-'}"

    # -- integrity --
    def verify_digest(self, progress: Optional[Callable[[int, int], None]] = None) -> Optional[bool]:
        _trace("Archive2.verify_digest: hashing archive body")
        if self.digest_kind != DIGEST_SHA256:
            raise VFAError(f"Unknown digest kind {self.digest_kind}; use a newer VFA.")
        h = hashlib.sha256(); pos, end = self.arc_start, self.footer_pos; total = end - pos
        while pos < end:
            n = min(1 << 22, end - pos); h.update(self.buf[pos:pos + n]); pos += n
            if progress: progress(pos - self.arc_start, total)
        ok = h.digest() == self.digest
        _trace(f"Archive2.verify_digest: {'match' if ok else 'mismatch'}")
        return ok

    # -- frames --
    def _read_frame_header(self, off: int, magic: bytes, what: str):
        if off < self.header_size or off + FRAME_SIZE > len(self.arc):
            raise VFAError(f"{what} lies outside the archive (corrupted archive).")
        hdr = self.arc[off:off + FRAME_SIZE]
        if struct.unpack("<I", hdr[FRAME.size:])[0] != crc32(hdr[:FRAME.size]):
            raise VFAError(f"{what} header failed its CRC32 check (corrupted archive).")
        m, coder, filt, flags, res, plen, raw_size, psize, raw_crc = FRAME.unpack(hdr[:FRAME.size])
        if m != magic: raise VFAError(f"{what} has the wrong frame magic {m!r} (corrupted archive).")
        if flags & ~KNOWN_FRAME_FLAGS or res:
            raise VFAError(f"{what} uses frame flags 0x{flags:x} this reader does not understand. Use a newer VFA.")
        if bool(flags & FF_ENCRYPTED) != self.encrypted:
            raise VFAError(f"{what} encryption flag disagrees with the archive header (corrupted archive).")
        body = off + FRAME_SIZE + (NONCE_LEN if self.encrypted else 0)
        end = body + plen + psize
        if end > len(self.arc): raise VFAError(f"{what} runs past the end of the archive (corrupted or truncated).")
        return {"off": off, "coder": coder, "filter": filt, "params_len": plen, "raw_size": raw_size, "payload_size": psize,
                "raw_crc": raw_crc, "hdr": hdr, "nonce": self.arc[off + FRAME_SIZE:body], "body": body, "end": end}

    def _frame_payload(self, fh, key) -> Tuple[bytes, bytes]:
        params = self.arc[fh["body"]:fh["body"] + fh["params_len"]]
        payload = self.arc[fh["body"] + fh["params_len"]:fh["end"]]
        if self.encrypted:
            try: payload = _aesgcm(key).decrypt(fh["nonce"], payload, fh["hdr"] + fh["nonce"] + params)
            except VFAError: raise
            except Exception: raise VFAError("Decryption failed (wrong password or corrupted data).", code=5)
        return params, payload

    # -- unlock / index --
    def unlock(self, password: Optional[str] = None):
        _trace(f"Archive2.unlock: {'deriving keys and reading' if self.encrypted else 'reading'} index")
        if self.encrypted:
            if password is None: raise VFAError("This archive is encrypted; a password is required.", code=5)
            kdf_id, kt, km, kp, salt = self.kdf
            self.data_key, self.index_key = _derive_keys(password.encode("utf-8"), kdf_id, kt, km, kp, salt)
        self._parse_index(self.read_index())
        _trace(f"Archive2.unlock: loaded {len(self.entries)} entries and {len(self.chunks)} chunks")
        if not NATIVE and any(c[3] != 0 or c[4] != 0 for c in self.chunks):
            vx.LOGGER.warning(f"Decoding with the slow pure-Python reference codec: {NATIVE_PROBLEM}")
        return self.entries

    def read_index(self) -> bytes:
        """The decrypted, checked index payload."""
        fh = self._read_frame_header(self.index_off, INDEX_MAGIC, "Index")
        if fh["end"] != len(self.arc) or fh["coder"] or fh["filter"] or fh["params_len"]:
            raise VFAError("Index frame is malformed (corrupted archive, or written by a newer VFA).")
        if fh["raw_size"] > MAX_INDEX: raise VFAError("Index is implausibly large (corrupted archive).")
        _, raw = self._frame_payload(fh, self.index_key)
        if len(raw) != fh["raw_size"] or crc32(raw) != fh["raw_crc"]:
            raise VFAError("Index failed its CRC32 check (corrupted archive).")
        return raw

    def _parse_index(self, raw: bytes):
        _trace(f"Archive2._parse_index: parsing {len(raw)} index bytes")
        r = vx._Reader(raw, "Index")
        if bytes(r.need(4, "tag")) != INDEX_TAG: raise VFAError("Index tag missing (corrupted archive).")
        n = r.u("<I", "chunk count")
        if n * IX_CHUNK.size > r.left: raise VFAError("Index truncated reading chunks.")
        self.chunks = []
        prev_end = self.header_size
        for i in range(n):
            off, raw_size, rcrc, coder, filt = IX_CHUNK.unpack(r.need(IX_CHUNK.size, "chunk"))
            fh = self._read_frame_header(off, CHUNK_MAGIC, f"Chunk {i}")
            if off != prev_end: raise VFAError(f"Chunk {i} is not where the previous one ends (corrupted archive).")
            if (fh["raw_size"], fh["raw_crc"], fh["coder"], fh["filter"]) != (raw_size, rcrc, coder, filt):
                raise VFAError(f"Chunk {i} header disagrees with the index (corrupted archive).")
            if raw_size > MAX_CHUNK: raise VFAError(f"Chunk {i} claims {raw_size} bytes, above the format limit.")
            self.chunks.append((off, raw_size, rcrc, coder, filt)); prev_end = fh["end"]
        if prev_end != self.index_off: raise VFAError("Chunk region does not end where the index begins (corrupted archive).")
        cnt = r.u("<I", "entry count")
        entries = []
        for _ in range(cnt):
            etype = r.u("<B", "entry type"); r.u("<B", "entry reserved"); plen = r.u("<H", "path length")
            try: path = bytes(r.need(plen, "path")).decode("utf-8")
            except UnicodeDecodeError: raise VFAError("Index contains a path that is not valid UTF-8.")
            if etype > ET_HARDLINK: raise VFAError(f"Unknown entry type {etype} for {path!r}; this archive needs a newer VFA.")
            mode = r.u("<I", "mode"); mtime = r.u("<q", "mtime"); mns = r.u("<I", "mtime ns"); size = r.u("<Q", "size")
            if mns >= 1_000_000_000: raise VFAError(f"{path!r}: invalid timestamp.")
            mlen = r.u("<I", "meta length"); meta = bytes(r.need(mlen, "meta")) if mlen else b""
            ne = r.u("<I", "extent count")
            if ne * IX_EXTENT.size > r.left: raise VFAError("Index truncated reading extents.")
            exts = [IX_EXTENT.unpack(r.need(IX_EXTENT.size, "extent")) for _ in range(ne)]
            if etype != ET_FILE and (exts or size): raise VFAError(f"{path!r} ({ET_NAMES[etype]}) claims file data.")
            total = 0
            for ch, off, ln in exts:
                if ch >= len(self.chunks) or off + ln > self.chunks[ch][1] or ln == 0:
                    raise VFAError(f"{path!r} has an extent outside its chunk (corrupted archive).")
                total += ln
            if total != size: raise VFAError(f"{path!r}: extents add up to {total} bytes, entry says {size}.")
            entries.append({"path": path, "mode": mode, "mtime": mtime, "mtime_ns": mns, "size": size, "entry_type": etype,
                            "meta": meta, "extents": exts, "blocks": [], "start_off": 0})
        nrec = r.u("<I", "record count")
        self.records = {}
        for _ in range(nrec):
            rtype, rflags, rlen = struct.unpack("<HHI", r.need(8, "record header"))
            data = bytes(r.need(rlen, "record"))
            if rtype == XR_ROUTING: self.records[rtype] = data
            elif rflags & XR_CRITICAL:
                raise VFAError(f"Archive uses index record type {rtype} this reader does not understand. Use a newer VFA.")
        if r.left: raise VFAError(f"Index has {r.left} unexpected trailing bytes (corrupted archive).")
        self.entries = entries
        _trace(f"Archive2._parse_index: parsed {len(entries)} entries, {len(self.chunks)} chunks, {len(self.records)} records")

    # -- chunk access --
    def _decode_unit_bytes(self, sel_files) -> int:
        """Memory one decoder worker holds: the decoded chunk and its payload (never larger than the chunk), plus
        the vulp-cm, vulp-stl, vulp-obj, vulp-3mf, vulp-mesh or vulp-scene model when the archive has such chunks."""
        cm = any(c[3] == CODER_CM for c in self.chunks)
        stl = max((stl_model_bytes(c[1]) for c in self.chunks if c[3] == CODER_STL), default=0)
        obj = max((obj_model_bytes(c[1]) for c in self.chunks if c[3] == CODER_OBJ), default=0)
        mf = max((mf_model_bytes(c[1]) for c in self.chunks if c[3] == CODER_3MF), default=0)
        mesh = max((mesh_model_bytes(c[1]) for c in self.chunks if c[3] == CODER_MESH), default=0)
        scene = max((scene_model_bytes(c[1]) for c in self.chunks if c[3] == CODER_SCENE), default=0)
        return max((2 * c[1] for c in self.chunks), default=0) + max(cm_model_bytes() if cm else 0, stl, obj, mf, mesh, scene)

    def _decode_chunk(self, i: int) -> bytes:
        """Decode one chunk without touching the shared LRU cache."""
        _trace(f"Archive2._decode_chunk: decoding chunk={i}")
        off, raw_size, rcrc, coder, filt = self.chunks[i]
        # Header and payload are two reads through _FileView, so both must be
        # covered by the same lock. Decryption and codec work happen outside it.
        with self._read_lock:
            fh = self._read_frame_header(off, CHUNK_MAGIC, f"Chunk {i}")
            params, payload = self._frame_payload(fh, self.data_key)
        cdc = _codec(CODERS, RESERVED_CODERS, "coder", coder, f"Chunk {i}")
        flt = _codec(FILTERS, RESERVED_FILTERS, "filter", filt, f"Chunk {i}")
        fparams, cparams = b"", b""
        if params:
            if len(params) < 2: raise VFAError(f"Chunk {i} parameters are malformed.")
            fl, = struct.unpack("<H", params[:2])
            if 2 + fl > len(params): raise VFAError(f"Chunk {i} parameters are malformed.")
            fparams, cparams = params[2:2 + fl], params[2 + fl:]
        try:
            data = cdc.decode(cparams, payload, raw_size)       # coder output is the filtered stream (filters keep the size)
            raw = flt.decode(fparams, data, raw_size)
        except VFAError as e:
            raise VFAError(f"Chunk {i}: {e}")
        if len(raw) != raw_size: raise VFAError(f"Chunk {i} decoded to {len(raw)} bytes, expected {raw_size} (corrupted archive).")
        if crc32(raw) != rcrc: raise VFAError(f"Chunk {i} failed its CRC32 check (corrupted archive).")
        _trace(f"Archive2._decode_chunk: verified chunk={i} raw={len(raw)} coder={CODERS[coder].name} filter={FILTERS[filt].name}")
        return raw

    def chunk_data(self, i: int) -> bytes:
        """Decode chunk i (frame -> decrypt -> coder -> inverse filter), checking size and CRC32. Caches the last one."""
        if i in self._cache:
            self._cache.move_to_end(i)
            _trace(f"Archive2.chunk_data: cache hit chunk={i}")
            return self._cache[i]
        raw = self._decode_chunk(i)
        # keep the last CACHE_CHUNKS decoded chunks: a deduplicated file alternates between its own chunk and the
        # chunk holding the shared segments, which would otherwise be decoded again for every extent
        self._cache[i] = raw
        while len(self._cache) > CACHE_CHUNKS: self._cache.popitem(last=False)
        return raw

    def iter_entry(self, e: dict) -> Iterator[bytes]:
        for ch, off, ln in e.get("extents", ()):
            yield memoryview(self.chunk_data(ch))[off:off + ln]

    def test(self, progress=None) -> dict:
        _trace(f"Archive2.test: checking {len(self.chunks)} chunks")
        total = 0
        for i in range(len(self.chunks)):
            total += len(self.chunk_data(i))
            if progress: progress(i + 1, len(self.chunks))
        _trace(f"Archive2.test: verified {total} raw bytes")
        return {"blocks": len(self.chunks), "bytes": total}

    MAX_OPEN = 128                            # extraction: files kept open at once (the rest are reopened as needed)

    def _write_files(self, sel_files, start, commit, finish, check_cancel, active, workers=1):
        """Chunk-major extraction: every needed chunk is decoded exactly once, in order, and its bytes are written
        at the right offset into every file that uses them. Dedup makes files share chunks, so a file-by-file order
        would decode the same chunk again and again. Memory: one decoded chunk at a time."""
        plan = collections.defaultdict(list)          # chunk -> [(entry, file offset, chunk offset, length)]
        remaining = {}
        for e in sel_files:
            pos = 0
            for ch, off, ln in e.get("extents", ()):
                plan[ch].append((e, pos, off, ln)); pos += ln
            remaining[id(e)] = pos
        state = {}                                    # id(entry) -> [out path, handle or None]
        lru = collections.OrderedDict()               # id(entry) -> entry, for files with an open handle

        def handle(e):
            k = id(e); st = state.get(k)
            if st is None:
                out, fw = start(e); st = state[k] = [out, fw, fw.name]; active.append((e, out, fw))
            elif st[1] is None:                       # reopen a file closed to stay under MAX_OPEN
                st[1] = open(st[2], "r+b"); active.append((e, st[0], st[1]))
            lru[k] = e; lru.move_to_end(k)
            while len(lru) > self.MAX_OPEN:
                ok, oe = lru.popitem(last=False); ost = state[ok]
                ost[1].close(); active[:] = [a for a in active if a[2] is not ost[1]]; ost[1] = None
            return st[1]

        def done(e):
            k = id(e); out, fw, tmp = state[k]
            if fw is None: fw = open(tmp, "r+b")
            else: lru.pop(k, None)
            active[:] = [a for a in active if a[2] is not fw]
            commit(out, fw); finish(e, out)

        for e in sel_files:                           # empty files first: nothing to decode
            if remaining[id(e)] == 0:
                check_cancel(); handle(e); done(e)
        chunk_ids = sorted(plan)
        if workers > 1 and chunk_ids:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                pending = collections.deque()
                chunk_iter = iter(chunk_ids)
                for _ in range(min(workers, len(chunk_ids))):
                    ch = next(chunk_iter)
                    pending.append((ch, pool.submit(self._decode_chunk, ch)))
                while pending:
                    check_cancel()
                    ch, future = pending.popleft()
                    data = memoryview(future.result())
                    try:
                        next_ch = next(chunk_iter)
                    except StopIteration:
                        next_ch = None
                    if next_ch is not None:
                        pending.append((next_ch, pool.submit(self._decode_chunk, next_ch)))
                    for e, fpos, off, ln in plan[ch]:
                        fw = handle(e); fw.seek(fpos); fw.write(data[off:off + ln])
                        remaining[id(e)] -= ln
                        if remaining[id(e)] == 0: done(e)
                    del data
            return
        for ch in chunk_ids:
            check_cancel()
            data = memoryview(self.chunk_data(ch))
            for e, fpos, off, ln in plan[ch]:
                fw = handle(e); fw.seek(fpos); fw.write(data[off:off + ln])
                remaining[id(e)] -= ln
                if remaining[id(e)] == 0: done(e)
            self._cache.pop(ch, None); del data       # used once: do not keep it around
