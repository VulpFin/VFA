# VFA2 container format: spec revision 10

VFA2 is VFA's chunked container. Revision 1 (M1) defined the container with the single coder `stored`. Revision 2
(M3) added the `vulp-tans` coder, four filters, the `segmented` filter and the ROUTING record. Revision 3 (M4) adds
the `vulp-lz` coder (LZ77 with a local and a long-range match finder, tANS-coded streams) and, in the writer,
content-defined dedup across chunks. Revision 4 (M5) adds the `vulp-cm` coder (bit-wise context mixing), an opt-in
maximum-compression tier that decodes about 100× slower than vulp-lz. Revision 5 adds the `vulp-stl` coder for
binary STL models. Revision 6 adds the `vulp-obj` coder for OBJ models. Revision 7 adds the `vulp-3mf` coder
for 3MF models. Revision 8 adds the `vulp-mesh` coder for binary PLY models. Revision 9 adds the `vulp-scene` coder
for binary FBX models, and new kinds of array to the layouts of `vulp-mesh`. **Revision 10 uses `vulp-scene` for GLB models
too, and adds its model 2, which knows unit quaternions.** The container itself is unchanged since revision 1: an older reader opens a newer archive and refuses, by name, exactly the chunks whose coder or filter it
lacks. Dedup needs no reader support at all; it is expressed with ordinary index extents.

- `vfa2.py` implements it: `Writer2` for writing, `Archive2` for reading. The codecs are C (`vulp/vulp.c`, built by
  `build_vulp.py` into the `_vulp` extension); `vulp_ref.py` is an independent pure-Python implementation of the
  same codecs, used to check the C code and as a slow fallback decoder.
- `vfa_extract.open_container()` picks VFA1 or VFA2 from the end magic. `vfa x/l/t`, `sfx_stub.py`,
  `sfi_stub.py` and `vfa_viewer.py` all go through it.
- `vfa c --format vfa2` writes VFA2.
- `vfa a` appends to a VFA2 archive (see *Appending*).
- `vfa c --recovery 5` and `vfa rr` put recovery data in front of an archive, and `vfa r` repairs a damaged one with it (see
  *Recovery data*, `vfa2_recovery.py`). That is not a revision of its own: the archive is the same with and without it.
- `test_vfa.py --format vfa2` is the correctness harness.

All integers are little-endian. "CRC32" means the zlib/IEEE CRC-32.

## Design rules

1. **Every chunk decodes on its own.** No chunk references another chunk's data. Long-range matching (M4) works
   *inside* a chunk; chunks are large (default 64 MiB, up to 1 GiB). Duplicate data *across* chunks is handled by
   the index instead: an extent is `(chunk, offset, length)` and may point into **any** chunk, so identical data is
   stored once and referenced from every file that contains it. Today the writer deduplicates whole identical
   chunks; content-defined dedup (sharing the common *parts* of two files, e.g. two versions of a setup exe) needs
   only a smarter writer, not a format change. One damaged chunk therefore never damages another, and random access
   costs at most one chunk decode per extent.
2. **Every chunk says how it was made.** Its frame names the filter and the coder. A reader that does not
   implement one of them refuses that chunk, naming the id (and the milestone it belongs to). It never guesses.
3. **Everything that matters is checked.**
   - header, each frame header, each chunk's *decoded* bytes, the index and the footer: each has a CRC32
   - the whole archive: a SHA-256 digest
   - encrypted archives: AES-256-GCM over every payload, with the cleartext frame header as associated data
4. **Streaming write.** The writer never seeks: header first, chunks as they fill, index and footer last. The
   output can be a pipe. (Recovery data is the exception: it is computed from the finished file and put in front of it.)
5. **The SFX/SFI/VFA1 conventions are kept.** The footer comes last; offsets are measured from the start of the
   archive (so `copy /b stub + a.vfa` works); the optional SFI manifest sits in front. New: the archive is still
   found after `signtool sign` appends an Authenticode certificate (see *Locating the archive*).

## Layout

```
[header][chunk frame]*[index frame][footer 66 B]
```

### Header (50 bytes in revision 1; `header_size` says how many)

| off | size | field | rule |
|---|---|---|---|
| 0 | 4 | magic | `VFA2` |
| 4 | 2 | header_size | 50 ≤ size ≤ 4096. Bytes past 46 + 4 are future *optional* fields; readers skip them. |
| 6 | 2 | spec_version | Revision of this document the writer used. Informational. |
| 8 | 2 | min_reader_version | A reader whose version is lower **refuses** ("needs a VFA2 reader of version N"). |
| 10 | 4 | required_features | bit0 `ENCRYPTED`. **Any unknown bit → refuse.** |
| 14 | 4 | optional_features | Unknown bits are ignored. |
| 18 | 1 | kdf_id | 0 none, 1 Argon2id, 2 scrypt |
| 19 | 1 | aead_id | 0 none, 1 AES-256-GCM |
| 20 | 1 | kdf_p | |
| 21 | 1 | reserved | 0 |
| 22 | 4 | kdf_t | Argon2 time / scrypt N |
| 26 | 4 | kdf_m | Argon2 KiB / scrypt r. Readers apply VFA1's caps (≤ 4 GiB of KDF memory). |
| 30 | 16 | salt | |
| size−4 | 4 | header CRC32 | over bytes `0 .. header_size−4` |

### Frames (chunks and the index)

```
magic[4]  "VCK2" (chunk) or "VIX2" (index)
u8  coder        u8 filter        u8 flags       u8 reserved (0)
u16 params_len   u64 raw_size     u32 payload_size   u32 raw_crc32
u32 frame-header CRC32   (over the 26 bytes above)
[nonce 12 B]     only if flags bit0 ENCRYPTED
params[params_len]
payload[payload_size]
```

- `raw_size`, `raw_crc32`: size and CRC32 of the chunk's **original** bytes, after decoding and the inverse
  filter. The CRC is on decoded output, so it catches a desynchronised codec, not just bit rot.
- `raw_size` ≤ 1 GiB (2^30). Readers refuse larger values, so memory per chunk is bounded.
- `flags`: bit0 ENCRYPTED. Any other bit, or a non-zero reserved byte, makes the reader refuse. Every frame's
  ENCRYPTED bit must match the header.
- `params`: empty, or `u16 filter_params_len, filter_params, coder_params`. Each filter/coder owns its own bytes.
- Chunks are contiguous: the first starts right after the header, and the last ends exactly where the index frame
  begins. The index frame uses coder 0, filter 0 and no params.

Decoding a chunk: decrypt (if encrypted) → coder decode → inverse filter → check `raw_size` and `raw_crc32`.

**Coders** (ids are never reused):

| id | name | params | status |
|---|---|---|---|
| 0 | stored | none | M1: payload = filtered data |
| 1 | vulp-tans | none | M3: see *vulp-tans* |
| 2 | vulp-cm | u8 model (1), u8 table bits (16..24) | M5: see *vulp-cm*. Opt-in (`--method cm`) |
| 3 | vulp-lz | none | M4: see *vulp-lz*. The writer's default. |
| 4 | vulp-stl | u8 model (1), u8 decimals (0..5), u8 prefix, u32 triangles | Revision 5: see *vulp-stl*. Used with `--method cm` or `--stl on` |
| 5 | vulp-obj | u8 model (1) | Revision 6: see *vulp-obj*. Used with `--method cm` or `--obj on` |
| 6 | vulp-3mf | u8 model (1) | Revision 7: see *vulp-3mf*. Used with `--method cm` or `--3mf on` |
| 7 | vulp-mesh | u8 model (1) | Revision 8: see *vulp-mesh*. Used with `--method cm` or `--ply on` |
| 8 | vulp-scene | u8 model (1; revision 10: 2) | Revision 9: see *vulp-scene*. Used with `--method cm`, `--fbx on` or `--glb on` |

**Filters** (all size-preserving bijections in this revision: filtered size = `raw_size`):

| id | name | params | status |
|---|---|---|---|
| 0 | none | none | M1 |
| 1 | delta | u8 stride, 1..32 | M3 |
| 2 | shuffle | u8 element size (2, 4, 8, 16), u8 mode (0 bytes, 1 bits) | M3. Called "bitshuffle" in the plan; mode 0 is byte-shuffle |
| 3 | bcj-x86 | none | M3 |
| 4 | bcj-arm64 | none | M3 |
| 5 | text | | reserved, not implemented (see *Known limits*) |
| 6 | segmented | segment list | M3: different filters for different parts of one chunk |

A filter or coder given parameters it does not define, or values outside the ranges above, is refused.

Adding a coder or filter does **not** need a format revision. An old reader refuses only the chunks that use it,
and names what is missing (for example "uses coder id 1 (vulp-tans (M3)), which this reader does not implement").

### Integer-only rule

Every coder and filter (and the writer's classifier) uses integer arithmetic only, so encoding and decoding are
bit-identical on every compiler, optimisation level and CPU. This includes the context-mixing coder (M5): its
predictors, mixers and probability maps are fixed-point, and its arithmetic coder works on 32-bit integers. `test_vfa.py --only native,codec` enforces this: source lint (C and
Python AST), a scan of the compiled code for floating-point instructions, identical output from gcc and clang at
`-O0`, `-O3` and `-O3 -march=native -ffast-math` (MSVC `/Od` and `/O2` on Windows), and bit-exact agreement between
the C codec and the pure-Python reference.

### vulp-tans (coder 1)

The payload is a sequence of blocks; their `len` fields add up to exactly the filtered size, and no bytes may
follow the last block. The writer uses 128 KiB blocks; a reader accepts any block length ≥ 1.

```
u8 kind    u32 len
kind 0 RAW:   len bytes
kind 1 RLE:   1 byte, repeated len times
kind 2 TANS:  u8 log (5..12)   u8 nsym-1   nsym x freq (LEB128, 1-2 bytes, canonical)
              u32 nbits   u16 state   bitstream[ceil(nbits/8)]
```

TANS block rules (any violation → the chunk is refused):

- `ts = 2^log`. `freq[s]` is the normalised frequency of symbol `s` for `s < nsym`; frequencies sum to exactly `ts`,
  and `freq[nsym-1] > 0`.
- **Spread:** `step = ts/2 + ts/8 + 3`, `pos = 0`; for each symbol `s` in order, `freq[s]` times: `cell[pos] = s`,
  `pos = (pos + step) mod ts`.
- **Decode table:** `next[s] = freq[s]`; for `u = 0 .. ts-1`: `s = cell[u]`, `x = next[s]++`,
  `nb[u] = log - floor(log2 x)`, `base[u] = (x << nb[u]) - ts`.
- **Decoding:** `X = state` (must be `< ts`), `pos = nbits`. For each of `len` symbols: output `cell[X]`; then take
  the `nb[X]` bits ending at `pos` (bits are numbered LSB-first through the bitstream bytes; `pos -= nb[X]`, value
  = bits `pos .. pos+nb[X]-1`, low bit first) and set `X = base[X] + value`.
- **End check:** after the last symbol, `pos` must be 0 and `X` must be 0 (the encoder's start state). Padding bits
  in the last byte must be 0. Together with the chunk CRC32, a corrupted block cannot silently decode.
- The writer's encoder (normalisation, table-size choice, block kind choice) is not normative: any encoder whose
  output decodes per the rules above is valid. VFA's own encoder is deterministic and integer-only.

Example: the 64 bytes `00`×48 `01`×16 as one TANS block (22 bytes):

```
02 | 40 00 00 00 | 05 | 01 | 18 08 | 33 00 00 00 | 11 00 | 40 55 55 55 f9 ff 07
kind len=64       log=5 nsym=2 f=24,8  nbits=51      state=17  bitstream (7 bytes)
```

### vulp-lz (coder 3)

The payload is a sequence of LZ blocks; their `raw_len` fields add up to exactly the filtered size, and no bytes may
follow the last block. Matches may reach back across blocks to any earlier byte **of the same chunk** (never into
another chunk). The writer aims for 1 MiB blocks; a reader accepts any size.

```
u32 raw_len (>= 1)   u32 nseq (<= raw_len / 4)   u32 nlit (<= raw_len)
u32 size, vulp-tans payload of the nlit literal bytes
u32 size, vulp-tans payload of nseq literal-length codes
u32 size, vulp-tans payload of nseq match-length codes
u32 size, vulp-tans payload of nseq offset codes
u32 nbits, extra-bits stream (ceil(nbits/8) bytes, bits LSB-first, read forwards; padding bits 0)
```

Each embedded stream is a complete vulp-tans payload (same block rules as coder 1) of exactly the stated length.

**Values.** Each literal length, match length and offset is sent as a code (one byte, in its stream) plus extra bits
(in the shared bit stream, in sequence order: literal length, match length, offset):
- `v < 16`: code `v`, no extra bits.
- otherwise `hb = floor(log2 v)`, code `= 16 + 2·(hb−4) + (bit hb−1 of v)`, extra = the low `hb−1` bits of v.
  Decoding code `c ≥ 16`: `k = c − 16`, `hb = k/2 + 4`, `v = ((2 + (k mod 2)) << (hb−1)) | extra`. Codes above 71 are
  invalid.

**Sequences.** For each sequence: copy `ll` literals (next bytes of the literal stream); then the match:
`ml = mv + 4`; the offset value `ov = 0` means "repeat the previous offset" (initially 1 at the start of each
chunk), otherwise the offset is `ov` (and becomes the previous offset). Copy `ml` bytes starting `offset` bytes back,
one byte at a time, so a short offset repeats a pattern. After the last sequence, the rest of the literal stream is
copied.

**Decoder rules** (any violation → the chunk is refused): every length and offset stays inside the block and the
chunk (`offset ≤` bytes already produced); the literals end exactly at the end of the block; every extra bit is
used; all four streams decode to exactly their stated lengths; no trailing bytes.

**Encoder (informative, not normative).** Two match finders feed a lazy parser (levels 0–6) or an optimal parser
(levels 7–9):
- *local:* hash chains (2^17 heads) over a 512 KiB sliding window, sized for an L2 cache;
- *long-range:* a sparse table of rolling hashes of 32-byte windows at content-defined anchor positions (about 1 in
  16 positions), covering the whole chunk. It stores positions only, at most 2^22 entries (16 MiB), whatever the
  chunk size. Found matches are extended backwards into the pending literals.
On long literal runs the parser searches fewer positions (level 9 searches all), but it still inserts every
position and checks every long-range anchor, so long repeats inside incompressible data (e.g. two installers that
carry the same compressed payload) are still found. Levels 0–6 trade chain depth for speed (`--level`).

Levels 7–9 use a price-driven optimal parse. The input is decided 4096 positions at a time. Every position gets its
match candidates: the repeat offset, the hash chain, and the long-range table. A forward pass keeps the cheapest way
to reach each position. Prices are bit costs in Q8 fixed point, taken from adaptive symbol counts. Each statistics
epoch is one LZ block: literals are seeded from the block's byte histogram, and code counts are halved. Exact
extra-bit counts are added. A candidate of 64 bytes or more is taken at once. The hash table has 2^20 heads, and
the window is 2 / 4 / 8 MiB at levels 7 / 8 / 9, capped at the input size, with chain depths 16 / 32 / 64.
Everything is integer arithmetic, so the output is the same on every compiler. The stream is ordinary vulp-lz:
decoders cannot tell which parser made it.

### Filters

`n` is the chunk's (or segment's) size; positions are offsets from the start of the chunk (or segment).

- **delta(d):** `out[i] = in[i] - in[i-d] (mod 256)` for `i ≥ d`; the first `d` bytes are copied.
- **shuffle(k, mode):** `m = n div k` elements.
  - mode 0: `out[b·m + j] = in[j·k + b]` for byte `b < k`, element `j < m`; the last `n - m·k` bytes are copied.
  - mode 1 (bit planes): `m8 = m` rounded down to a multiple of 8, `g = m8/8`. For byte `b < k` and bit `i < 8`,
    plane `(b, i)` is the `g` bytes at `out[(8b + i)·g ...]`; bit `t` of plane byte `q` is bit `i` of
    `in[(8q + t)·k + b]`. The last `n - m8·k` bytes are copied.
- **bcj-x86:** scan `i = 0, 1, ...` while `i + 5 ≤ n`. If `in[i]` is `E8` or `E9`: when byte `i+4` is `00` or `FF`,
  replace the u32 at `i+1` by `((v ± (i+5)) mod 2^25)` sign-extended from bit 24 (`+` to encode, `-` to decode);
  then, **converted or not**, continue at `i + 5`. Otherwise continue at `i + 1`. (Consuming 5 bytes even when not
  converting is what makes the transform invertible: a decision never reads a byte that a later conversion
  rewrites.)
- **bcj-arm64:** for each 4-byte-aligned word `w` (LE) with `(w & 0xFC000000) = 0x94000000` (BL): replace its low
  26 bits `imm` by `(imm ± i/4) mod 2^26`.
- **segmented (6):** params = `u32 count`, then `count` × (`u32 length`, `u8 filter`, `u8 params_len`, params).
  Each segment is filtered on its own with filter 0–4 (never 6), positions starting at 0. Lengths are ≥ 1 and add
  up to exactly `raw_size`; trailing parameter bytes are refused.

### Encryption

```
master   = Argon2id / scrypt(password, salt, header params)          (same KDFs and caps as VFA1)
data_key || index_key = HKDF-SHA256(master, salt, info="VFA2 keys v1", 64 bytes)
payload  = AES-256-GCM(key, nonce = 12 random bytes stored in the frame,
                       aad = frame header (30 B) || nonce || params)
```

- Chunks use `data_key`; the index frame uses `index_key`.
- Random nonces, so an append can never reuse one: VFA1 needed a generation counter for this.
- The frame header and params are authenticated. The coder/filter ids, sizes and CRC stay readable (the format
  stays self-describing) but cannot be changed undetected.
- Dedup is turned off when encrypting, so identical files do not reveal themselves as shared chunks.

### Index (payload of the index frame)

```
"VID2"
u32 n_chunks,   n x (u64 frame_offset, u64 raw_size, u32 raw_crc32, u8 coder, u8 filter)
u32 n_entries,  n x entry
u32 n_records,  n x (u16 type, u16 flags, u32 len, data[len])
entry:
    u8 type (0 file, 1 dir, 2 symlink, 3 hardlink)   u8 reserved   u16 path_len   path (UTF-8, '/'-separated, relative)
    u32 mode   i64 mtime (s)   u32 mtime_ns   u64 size   u32 meta_len   meta (JSON, same keys as VFA1)
    u32 n_extents,  n x (u32 chunk, u64 offset_in_chunk, u64 length)
```

- Each chunk record must equal its frame header (offset, size, CRC, coder, filter). Frames must be contiguous.
- A file's extents must lie inside their chunks, have non-zero length, and add up to `size`. Several entries may
  share an extent (dedup). Non-file entries carry no extents and size 0.
- **Records:** `flags` bit0 CRITICAL means a reader that does not know `type` must refuse. Unknown non-critical
  records are skipped.
- **Type 1 ROUTING** (non-critical, written from revision 2 on): UTF-8 JSON
  `{"v": 1, "chunks": [{"chunk", "filter", "coder", "raw", "stored", "why", "est", "segments": [...]}]}` saying why
  each chunk got its filter and coder: the classifier's size estimate for every candidate filter, the winner, and
  why a chunk was stored instead. Debugging information only: readers never depend on it, and `vfa l --routing`
  prints it.
- Unknown entry types and trailing bytes are refused.

### Footer (66 bytes, always last)

```
u64 index_offset   u64 index_frame_len   u64 archive_len   u8 digest_kind (1 = SHA-256)   digest[32]
u32 footer CRC32   "/VFA2"
```

- `archive_len` counts from the `V` of the header to the end of the footer. So
  `archive_start = end − archive_len`.
- The digest covers `archive_start .. footer`.
- `index_offset + index_frame_len` must be exactly where the footer starts.

## Locating the archive

1. `end` = file size.
2. **Signed stubs.** If the file is a PE whose security directory (Authenticode) points at a certificate table
   that ends exactly at `end`, then `end` = the table's start, minus up to 7 zero padding bytes. Without this step,
   signing an installer would hide its payload.
3. `end − 5 .. end` must read `/VFA2`. `/VFA1` means a VFA1 archive; `open_container()` dispatches on this.
4. Read the footer; `archive_start = end − archive_len`; the header magic must be there.
5. An SFI manifest (`[JSON][u32 len]["/VFIM1"]`) may sit immediately before `archive_start`, exactly as in VFA1.
6. Recovery data may sit immediately before that (see *Recovery data*). A reader that does not know it takes it for a part of
   the program in front of the archive, which every reader skips.

### vulp-cm (coder 2)

Context mixing: every bit of the (filtered) chunk is arithmetic-coded with a probability predicted for that bit
from what came before it in the chunk. The decoder runs the same model, so it is exactly as slow as the encoder
(about 0.5–1 MB/s) and needs the same memory. The model starts empty in every chunk.

**Params:** `u8 model`, `u8 table_bits`. Model 1 is the one described here; a reader refuses any other model by
number. `table_bits` (16..24) sizes the context tables: 9 tables of 2^table_bits bytes, a match table of
4 · 2^table_bits bytes, plus about 5 MiB of fixed state (about 55 MiB at 22, 220 MiB at 24). Any other length or
value is refused.

**Payload:** the arithmetic coder's output, then nothing. The coder keeps a 32-bit range `[x1, x2]` (initially
`[0, 2^32−1]`). For each bit, MSB first in each byte, with `p` = the model's 12-bit probability that the bit is 1
(1..4095):

```
xmid = x1 + (x2 − x1 >> 12) · p + ((x2 − x1 & 0xfff) · p >> 12)      (32-bit unsigned)
bit 1: x2 = xmid        bit 0: x1 = xmid + 1
while the top bytes of x1 and x2 are equal: emit that byte; x1 <<= 8; x2 = (x2 << 8) | 255
```

After the last bit the encoder emits the 4 bytes of `x1`, high byte first. The decoder reads 4 bytes into `x`, decides
`bit = (x <= xmid)`, and shifts in one payload byte wherever the encoder emitted one. A payload that runs out early,
or has bytes left over at the end, is refused.

**Model 1.** The normative definition is `vulp/vulp_cm.c`; `vulp_ref.py` is a line-by-line transcription, and the
test harness requires the two to agree bit for bit. In outline:
- *Context models (9):* hashes of the last 1, 2, 3, 4, 5 and 6 bytes; the current word (letters, case-folded); the
  current and previous word; the byte above in the previous line together with the column. Each context gets a
  16-byte bucket per nibble (a check byte, then one bit-history state per bit position in the nibble), found among
  two neighbouring buckets by its check byte; on a miss the less-used bucket is reset and taken over. A bit history
  (counts of 0s and 1s, capped at 7, the larger one halving past 2 when the other bit occurs, plus the last bit) is
  mapped to a probability by a per-model adaptive table.
- *Order 0* (the partial byte) and a *match model*: the position after the most recent occurrence of the last 6
  bytes (found by hash, verified backwards, at least 6 bytes) predicts the next bit, with a confidence learned per
  match length.
- *Mixing:* the stretched predictions (ln(p/(1−p)) in fixed point) are combined by two single-layer mixers, whose
  weight sets are chosen by the partial byte and match state, and by the previous byte and bit position. Their
  average is refined by two adaptive probability maps (contexts: partial byte; partial byte and previous byte).
  All weights and maps learn after every bit.

### vulp-stl (coder 4)

For chunks that hold part of a binary STL file: an 84-byte file header, then one 50-byte record per triangle (normal
3 × f32, three corners 3 × 3 × f32, u16 attribute). STL repeats every corner in full for each triangle that touches it,
about six times in an ordinary closed model. This coder reads the records as triangles and stores each corner once.
The output is exact, bit for bit, whatever the bytes are (infinities, NaNs, −0, wrong normals, or not a model at all).

**Params** (7 bytes; any other length is refused):

| field | rule |
|---|---|
| u8 model | 1, described here. A reader refuses any other model by number. |
| u8 decimals | 0..5. 0: coordinates are predicted as f32 bit patterns. d > 0: as integers, round(value · 10^d). The writer uses 0, 3, 4 or 5. |
| u8 prefix | plain bytes before the first triangle (84 in a file's first chunk, else 0) |
| u32 triangles | `prefix + 50 · triangles ≤ raw_size`; the rest of the chunk is plain bytes after the last triangle |

`raw_size` must be at most 2^28, which bounds the decoder's memory. The writer uses filter 0 with this coder.

**Payload:** one arithmetic-coded bit stream with the coder of vulp-cm (same interval arithmetic, 12-bit probabilities,
4 flush bytes; it must be used up exactly). It holds the prefix bytes, the triangles, then the remaining bytes.

**Model 1.** The normative definition is `vulp/vulp_stl.c`; `vulp_ref.py` is a transcription, and the test harness
requires the two to agree bit for bit. Everything starts empty in every chunk. In outline, for each triangle:
- *Corners:* one decision says whether the corner is a new vertex. If not, up to 14 guesses are tried in order: the far
  ends of open edges at the corners already known (an edge is open until a second triangle uses it in the other
  direction), the corners of the last two triangles, and the vertices numbered just after them. If all are wrong, the
  vertex number is coded as a difference.
- *Coordinates of a new vertex*, each: equal to that of a nearby vertex; or equal to what followed the same values or
  steps earlier; or a difference from a prediction (the parallelogram across the shared edge where there is one). With
  decimals > 0, a value that is not the f32 nearest to such a decimal gets a correction in units of its last place.
- *Normal:* equal to the previous one, the one computed from the corners, a neighbour's, or a remembered one; otherwise
  its two smaller components as differences from the computed normal and the largest from the unit length.
- *Attribute:* equal to the previous one, or 16 bits.

Numbers are coded as bit length, sign and bits. Every decision is predicted by up to six adaptive probabilities, found by
hashed contexts in one table of 2^b slots (b = bit length of the triangle count + 2, within 14..22), and combined by a
mixer as in vulp-cm. Walks along the open edges of a vertex stop after 64 steps, so no input makes decoding slow.

**Cost:** about 8–20 MB/s in both directions. Memory: up to 64 MiB of tables, plus 10–20 bytes per triangle for an
ordinary closed model, and at most 480 bytes per triangle (320 MiB for a 64 MiB chunk) if no triangles share anything.

### vulp-obj (coder 5)

For a chunk that holds one whole Wavefront OBJ file: text with a line per vertex position (`v`), texture coordinate
(`vt`), normal (`vn`) and face (`f`). The output is exact, byte for byte, whatever the text is. The coder takes any bytes
except 1 and 2; the writer leaves a file with those to the other coders.

**Params:** u8 model = 1, described here. A reader refuses any other model by number, and any other length. `raw_size`
must be at most 2^28. The writer uses filter 0 with this coder.

**Payload:** a 26-byte header, then one arithmetic-coded bit stream with the coder of vulp-cm (12-bit probabilities, 4
flush bytes; it must be used up exactly).

| offset | field | rule |
|---|---|---|
| 0 | u32 lines | at most `raw_size`. A line ends with its `\n`; the last one may lack it. |
| 4 | u8 flags | bit 0: no two vertices are equal. Bit 1: normals are not unit vectors. Others 0. |
| 5 | u8 syntax | 0 in a chunk with coder 5. 1 inside vulp-3mf, see there. |
| 6 | 4 × number format | positions, texture coordinates, normals, further numbers on `v` lines (colours, w) |

A number format is u8 kind, u8 decimals, u8 zeros, u8 style, u8 numbers per line (at most 8; 3 for positions and normals):

| kind | a number is stored as | rule |
|---|---|---|
| 0 fixed | integer × 10^−(decimals − zeros) | always `decimals` digits after the point, the last `zeros` of them 0; decimals ≤ 18, style 0 |
| 1 free | integer × 10^−decimals | no zeros at the end; style 0, or 128: whole numbers end in `.0`; zeros 0 |
| 2 f32 | the bits of an f32 | style 0: printed as `%f`; 1..17: as `%.<n>g`; 18: as the shortest text of the same f64; + 128 as above; decimals and zeros 0 |

A number that its format would not print exactly as it stands in the file is an *exception*, stored as text (at most 64
characters). So the choice of formats affects the size, never the result.

**Model 1.** The normative definition is `vulp/vulp_obj.c`. `vulp_ref.py` has a transcription of the decoder; the test
harness requires the two to agree, on damaged payloads too. How the encoder splits lines and picks formats is not part of
the format. Everything starts empty in every chunk. The stream holds, in this order:
1. *Lines.* Each line refers to a template: the line's text with a byte 1 in place of each number (a byte 2 for a minus
   sign and a number that counts back from the last row, in faces and `l` lines). Templates are predicted from the lines before. A new
   one is followed by its text. A template without such bytes is a line of plain text, such as a comment or `usemtl`.
   The others must be well-formed `v`, `vt`, `vn`, `f` or `l` lines; all corners of a face have the same form, and there
   is something between any two numbers. No two templates are equal, so there are at most `raw_size / 3 + 65,792`; a
   reader refuses more. The templates of all lines together, plus the length of every exception less one, are at most
   `raw_size` bytes.
2. *Faces*, and lines through vertices (`l`), in file order. A corner is a new vertex or a known one, found as in
   vulp-stl among the far ends of open edges, the last faces and the next numbers. The position of a new vertex follows
   at once, predicted from the corners already known and the face across the shared edge. Texture coordinates and
   normals are first looked for at the face across the edge, then at the vertex, then at the next unused number; a
   new texture coordinate's value follows at once.
3. *Positions and texture coordinates that no face uses*, then the further numbers on `v` lines, each predicted from the
   rows before.
4. *Normals*, predicted from the finished shape: the sum of the unit normals of the faces that use the normal, weighted by
   the angle at the corner or equally, or of all faces at the vertex; whichever has worked best lately. The third
   component follows from the unit length. A normal can also equal an earlier one.

The number of open edges is at most `raw_size / 16 + 1024`; further edges are not remembered. Walks along the open edges
of a vertex stop after 64 steps, so no input makes decoding slow.

**Cost:** about 10–14 MB/s of text in both directions. Memory: up to 48 MiB of tables, plus at most 12 bytes per byte of
text (about 5 for an ordinary model).

### vulp-3mf (coder 6)

For a chunk that holds one whole 3MF file. A 3MF file is a ZIP whose biggest members are XML text with the mesh. Deflated
data cannot be compressed again, so this coder keeps the *unpacked* members, and the reader deflates them again. That
gives the same bytes only if it takes every decision that the original program took, so the two compressors that 3MF
files are usually made with are part of this format, with their behaviour frozen.

**Params:** u8 model = 1, described here. A reader refuses any other model by number, and any other length. `raw_size`
must be at most 2^28. The writer uses filter 0 with this coder.

**Payload:**

| field | rule |
|---|---|
| u32 parts, u32 size of R, u32 size of T | sizes unpacked; R + T at most 2^28, and at most 16 × `raw_size` + 65,536 |
| parts × { u8 method, u32 size, u32 output size } | see below |
| stream R | ZIP headers, members kept as they are, other unpacked members |
| stream T | unpacked `.model` members: the model text |

A stream is u8 coder, u8 params length, u32 coded length, the params and the coded bytes. The coder is 0, 2 or 3 with
params as in a chunk, or, for T only, 5 with params `01` and syntax 1. Nothing may follow stream T.

The chunk is the output of the parts, one after the other. Each part takes the next `size` bytes (at least 1) of R, or
of T if bit 7 of its method is set. All of R and T must be used, and the output sizes must add up to `raw_size`. The low 7 bits
of the method:

| method | output |
|---|---|
| 0 | the bytes themselves; output size = size, bit 7 clear |
| 0x01..0x09 | raw deflate data as zlib writes it at that level, with memLevel 8 |
| 0x11..0x19 | the same with memLevel 9 |
| 0x22..0x2a | raw deflate data as miniz 2.1.0 writes it at level 2..10 |

"As zlib writes it" means version 1.2.11 or 1.3 with a 32 KiB window, the default strategy, and all input in one stream
that is finished once, without flushes. The normative definition is `vulp/vulp_zip.c`; `vulp_ref.py` has a second one.
Linking against zlib instead is not enough: distributions ship variants that write other bytes. A deflate part has an
output size of at least 64. If the deflate data does not have exactly the output size, the chunk is damaged.

**The model text (vulp-obj, syntax 1).** The payload of vulp-obj holds the text of the 3MF model part. Everything is as
described for OBJ, except:
- A line ends after `\n`, or after a `>` that no line end follows. (Only the encoder depends on this.)
- The templates with numbers are those that begin, after white space, with `<vertex ` or `<triangle `. They hold exactly
  three bytes 1, each directly between two `"`, and no byte 2. They count as a `v` line with three numbers and as an
  `f` line with three corners that name positions only.
- Indices count from 0, and start again in every mesh of the file: from the first vertex after a triangle. An index
  below that vertex is refused.

**Cost:** about 1 MB of 3MF per second to pack and 1.6 to unpack, which is about 10 MB/s of model text. Memory: that of
vulp-obj for the model text, plus the two streams. A reader can only bound them by the rule above: 3 × the largest R + T, plus
48 MiB + 12 bytes per byte of it.

### vulp-mesh (coder 7)

For a chunk that holds one whole file made of number arrays, such as a binary PLY model. The coder knows no file formats:
a *layout* in the payload says where the arrays are, so a reader needs no PLY parser, and a later writer can describe
other kinds of file.

**Params:** u8 model = 1, described here. A reader refuses any other model by number, and any other length. `raw_size`
must be at most 2^28. The writer uses filter 0 with this coder.

**Payload:** u32 size of the layout (at most `raw_size` + 1024), u32 size of the rest (at most `raw_size`), the layout and the
rest as two streams (u8 coder, which is 0, 2 or 3, u8 params length, u32 coded length, params, coded bytes, as in
vulp-3mf), then the mesh stream up to the end.

**Layout:** u32 numbers. It is a list of groups until it ends: 0 and one *array* is a table; 1 is a mesh:

| numbers | meaning |
|---|---|
| 1, V, C, S | V (1..256) arrays with a row per vertex, C (0..256) with a row per corner, S face lists |
| V arrays | the first has role 1; all have the same number of rows |
| S × { type, corners, faces, offset, gap } | type: number type (2..7), + 16 if big-endian, + 256 × size of the count (0, 1, 2, 4). + 32 (revision 9): the last vertex number of each face is stored with all its bits inverted; only for i32 without counts. corners: 3..255 for every face, or 0 if the counts (or the mesh stream, for + 32) say. A face is its count, its vertex numbers and gap other bytes |
| C arrays | with as many rows as the faces have corners, unless + 8192 or role 8 says otherwise; no role 1, 7 or 9 |

An array is six numbers: role + 256 × number type + 4096 if big-endian + 8192 or 16384 (below); numbers per row (1..64); rows (at least 1); offset of
the first row; step; rows per run. A run is that many rows without a gap between them; runs start `step` bytes apart.

- Number types: 0 f32, 1 f64, 2 i8, 3 u8, 4 i16, 5 u16, 6 i32, 7 u32, 8 i64.
- An offset of 2^32 - 1 (revision 9) stands for the end of the array or face list before it, and a step of 0 for runs without gaps.
- + 8192 (revision 9), for a corner array of any number of rows: each corner names one of its rows. The array of those numbers
  follows it: role 0, type 2..7, one number per row, a row per corner.
- + 16384 (revision 9), for roles 2, 5 and 6 in f64: the rows are unit vectors in full precision, so the third number is
  predicted from the other two with 59 bits instead of 30.
- Roles: 0 any numbers, 1 positions (three f32 or f64), 2 normals (three numbers of types 0..5), 3 texture coordinates,
  4 colours. Revision 9 adds 5 tangents (three or four numbers of types 0..5) and 6 binormals (three of them), 7 a track
  (a table of f32 or f64 that changes smoothly, such as animation keys; not in a mesh) and 8 edges (a corner array of i32, one
  number per row, any number of rows: the corners at which the edges of the mesh start). Revision 10 adds 9, a track of unit quaternions (a table of f32 or f64, four
  numbers per row; not in a mesh). Roles choose predictions, and never
  change what is stored.

Everything must lie inside the file, and no byte may be named twice. Bytes that are not named are the rest, in file order; the
size of the rest must match exactly. Any other value, role or group is refused, so later revisions can add some. What revision 9 adds occurs only inside vulp-scene:
the layouts of coder 7 are still written as revision 8 has them, so a reader of revision 8 can read those chunks.

**Mesh stream.** One arithmetic-coded stream with the probability model of vulp-stl, for the groups in order. The normative
definition is `vulp/vulp_mesh.c`; `vulp_ref.py` has a transcription of the decoder; the test suite requires both to accept
and refuse the same damaged data. In outline:

- A table codes each row after the three rows before it.
- In a mesh, each corner names a point (new, or a guess from the open edges and the last faces, or a number) and then
  one of the vertices at that point, as equal positions often occur under several numbers. New positions follow at once,
  predicted across the edge that the face shares with an earlier one.
- Other arrays follow in the order in which the faces use the vertices. Normals are predicted from the shape: the
  normals of the surrounding faces, weighted by angle, equally or by area, whichever did best lately.
- Normals per corner (revision 9) are predicted from the face, from the point, or from the faces around the point that meet
  at less than 30 or 60 degrees, whichever did best lately. Tangents come from the texture coordinates, or from the same point
  or the corner before, turned into the plane of the normal; binormals are the cross product of normal and tangent.
- A track is predicted by its last value, or by a line or a curve through the last ones. In a row of a unit quaternion, the
  number that was largest in the row before comes last and is also predicted from the other three, whose squares add up to 1 with it.
- Floats are predicted in fixed point with a common exponent and coded as distances between bit patterns. Nothing is rounded: every bit
  pattern comes back, including NaNs and -0. An f64 array whose numbers are all exactly f32 is coded as f32.
- All arithmetic is on integers.

**Cost:** about 4 MB/s to pack and 6 to unpack. Memory: 42 MiB of tables and at most 13 bytes per byte of the file, plus the
layout and the rest. Counts are checked against the file's size before anything is allocated for them.

### vulp-scene (coder 8)

For a chunk that holds one whole file with many arrays, each of them possibly deflated, as in a binary FBX model, or not, as in a GLB model. The arrays
are unpacked and sorted into an *image*, which vulp-mesh codes. The decoder makes the image, then packs the arrays again and
puts the file together.

**Params:** u8 model = 1 or 2, described here. Model 2 (revision 10) is the same, but its layout may have arrays of role 9; the
writer uses it only for those. A reader refuses any other model by number, and any other length. `raw_size`
must be at most 2^28. The writer uses filter 0 with this coder.

**Payload:** u32 size of the image, u32 size of the rest, u32 size of the layout, u32 number of parts, u8 flags; then one stream
(as in vulp-3mf: u8 coder, which is 0, 2 or 3, u8 params length, u32 coded length, params, coded bytes) that holds the rest, the
layout and the table of parts, one after another; then the mesh stream up to the end. Rest, layout and mesh stream are those of
vulp-mesh, with the image in place of the file.

Limits: the image has at most 5 × `raw_size` + 65536 bytes and at most 2^28, the rest no more than the image, the layout no more
than the image + 1024, and there are at most `raw_size` / 16 + 64 parts.

**Table of parts**, in file order, stored in columns: all methods (u8), all stream numbers (u8), all sizes (u32), all packed
sizes (u32).

- The image is made of 256 streams, one after another. Each part takes its next `size` bytes (at least 1) from its stream.
- Method 0: the bytes go to the file as they are; the packed size is 0.
- Otherwise the low 6 bits are a deflate method of vulp-3mf and the high 2 bits choose the two bytes of the zlib header: `78 01`,
  `78 5e`, `78 9c` or `78 da`. The file gets the header, the deflated bytes and the Adler-32 of the unpacked bytes
  (big-endian): together exactly the packed size, which is at least 16.
- The sizes must add up to the image and to `raw_size`. This is checked before anything is allocated or packed.

**Flag 1, FBX nodes:** in a binary FBX file each node starts with the position of its end. With this flag, the parts give a
file in which that number is the size of the node instead (end minus start of the node), because sizes repeat and positions do
not. The decoder turns them back: from byte 27 on, a node is u32 end, u32 number of properties, u32 size of the properties, u8
length of the name (the first three are u64 if the u32 at byte 23 is 7500 or more), the name, the properties, and then, if
the node goes on, more nodes. A node whose end is 0 closes a list, and outside all nodes it ends the walk. Nodes that do not
nest, or that leave the file, are refused. Other flags are refused.

**Cost:** about 2 MB/s to pack and 4 to unpack for FBX, 3 and 5 for GLB. Memory: what vulp-mesh needs for the image, plus the image, the rest and the file.

## Writer behaviour (vfa.py / Writer2)

- **Non-solid** (default): each file starts a new chunk; files larger than the chunk size are split.
- **`--solid`**: files are packed back to back into chunks of 2^`--chunk-exp` bytes (default 2^26 = 64 MiB). A
  file may span chunks.
- Identical chunks (same SHA-256) are written once, unless encrypting.
- **Cross-chunk dedup** (default; `--no-dedup` turns it off; always off when encrypting). Each file's bytes are cut
  into content-defined segments (gear rolling hash, 16 KiB minimum, about 64 KiB on average, 256 KiB maximum). A
  segment of 4 KiB or more whose SHA-256 was seen before is not written again: the file gets an extent pointing at
  the earlier copy, in an earlier chunk or earlier in the current one. Because the cut points depend only on
  content, data shifted by insertions (a new version of an installer) still lines up. The writer keeps only the
  segment fingerprints (at most 2^20, about 200 MiB of RAM, covering ~64 GiB of distinct data), never the data. Readers
  need nothing new: these are ordinary extents. VFA's reader extracts chunk by chunk (each needed chunk is decoded
  once, and its bytes are written at the right offsets into every file that uses them), so deduplicated files do not
  cost repeated decodes, and extraction holds one decoded chunk at a time. Reading one file on its own (random
  access, the viewer) keeps the last two decoded chunks.
- **Coder:** `--method lz` (default), `--method cm`, `--method tans` or `--method stored`. A chunk that the coder does
  not make smaller is stored, and the ROUTING record says so.
- **`--method cm`** is the maximum-compression tier. Each chunk is filtered as for vulp-lz, then coded with both
  vulp-cm and vulp-lz. vulp-cm is kept only if it writes at least 1% less (payload and parameters) than vulp-lz, or
  than the raw chunk when vulp-lz cannot shrink it; otherwise vulp-lz (about 100× faster to decode) is kept. So text,
  code and other modelled data get vulp-cm, while already-compressed data stays on vulp-lz or stored. The ROUTING
  record gives both sizes. `--level` picks the table size: 0–3 → 20 bits, 4–6 → 22 (the default), 7–9 → 24.
- **`--stl auto|on|off`** decides about vulp-stl. `auto` (the default) uses it only with `--method cm`, because vulp-stl
  unpacks more slowly than vulp-lz and VFA versions without it cannot read those chunks; `on` also uses it with
  `--method lz`. A file counts as binary STL if the triangle count in its header matches its size (up to 4 KiB of
  leftover bytes are allowed); the name does not matter. Such a file of 4 KiB or more gets chunks of its own, also with
  `--solid`, cut between triangles at the chunk size or 64 MiB, whichever is smaller. A chunk keeps vulp-stl only if that
  writes at least 1% less than vulp-lz; otherwise it is coded like any other chunk. A part whose content-defined
  segments are at least half stored already is deduplicated instead. Text STL files are treated as ordinary files.
- **`--obj auto|on|off`** decides about vulp-obj in the same way: `auto` only with `--method cm`, `on` also with
  `--method lz`. A file counts as OBJ if its name ends in `.obj` and its first 4 KiB hold no byte below 9 (compiled object
  files are called `.obj` too). It gets one chunk of its own if it has at least 4 KiB (16 KiB with `--solid`, where small
  files do better together) and at most 64 MiB or the chunk size, because it cannot be cut. Other files are coded as
  before. vulp-obj is kept if it writes at least 1% less than vulp-lz. With `--method cm`, vulp-cm is kept instead where
  it writes at least 1% less than vulp-obj, which happens with files of few faces or odd numbers.
- **`--3mf auto|on|off`** decides about vulp-3mf in the same way. A file counts as 3MF if its name ends in `.3mf` and it
  starts with `PK\x03\x04`; the size limits are those of `--obj`. Members are found through the ZIP's central directory;
  whatever is odd there is kept as plain bytes. A deflated member of 64 bytes or more is unpacked if one of the methods
  of vulp-3mf gives back exactly its bytes. Members named `*.model` go to the model text. Both streams are also coded with
  the ordinary coder, and vulp-3mf is kept by the same rule as vulp-obj.
- **`--ply auto|on|off`** decides about vulp-mesh in the same way. A file counts as PLY if its name ends in `.ply` and its
  header says `ply` and `format binary_...`; the size limits are those of `--obj`. The header gives the layout: neighbouring
  properties of one type become one array; `x y z`, `nx ny nz`, colours and `u v` get their roles; `vertex_indices` of the
  element `face` are the faces. Packed bits (`uint` properties) and the header go to the rest. If the faces do not hold
  (an index that is not a vertex, say), only the vertices are described. vulp-mesh is kept by the same rule as vulp-obj.
- **`--fbx auto|on|off`** decides about vulp-scene in the same way. A file counts as FBX if its name ends in `.fbx` and it
  starts with `Kaydara FBX Binary`; the size limits are those of `--obj`. Arrays of four numbers or more are taken out; a deflated
  one only if a method of vulp-3mf gives back exactly its bytes. `Vertices` and `PolygonVertexIndex` of one `Geometry` are a
  mesh, with the layers (normals, texture coordinates, tangents, binormals, colours, each with its index) and edges that fit it;
  all arrays of a mesh are in stream 1. Of the others, those of one name and type are one table and one stream. All else stays in
  stream 0, the rest. A file whose nodes do not nest gets no flag 1. vulp-scene is kept by the same rule as vulp-obj.
- **`--glb auto|on|off`** decides about vulp-scene for GLB files in the same way. A file counts as GLB if its name ends in `.glb`
  or `.vrm` and it starts with `glTF` and version 2; the size limits are those of `--obj`. The JSON part (up to 8 MiB) says where the arrays
  are. Primitives that share their `POSITION` are one mesh, with their triangle lists as its face lists and all attributes and
  morph targets of as many rows as its arrays. Animation times and values are tracks, rotations in f32 those of unit
  quaternions; tracks and other arrays outside meshes are collected in streams by kind and type. All else stays in stream 0:
  the JSON part, pictures, and whatever is odd, sparse, packed with Draco or meshopt, or already part of another array. The flags are 0.
- **Filter:** `--filter auto` (default) or a forced filter (`none`, `delta:N`, `shuffle:K`, `bitshuffle:K`,
  `bcj-x86`, `bcj-arm64`). Auto routing:
  1. The chunk is cut into *units* at file boundaries: a file piece of 256 KiB or more is its own unit (split at
     8 MiB); smaller files are pooled into runs of about 1 MiB.
  2. Each unit is sampled (up to 4 × 64 KiB, evenly spread, 64-byte aligned). Every candidate filter (none, delta
     1/2/4/8, shuffle 2/4/8, bit-shuffle 4/8, bcj-x86, bcj-arm64) is applied to the sample and its order-0 coded
     size is estimated with an integer log2 (Q16).
  3. The lowest estimate wins if it beats `none` by more than 1/64; ties go to the earlier candidate.
  4. Adjacent units with the same filter are merged. One filter for the whole chunk is written as that filter;
     otherwise as `segmented`.
  With vulp-lz, order-0 statistics are the wrong yardstick (BCJ helps matches, not byte statistics), so step 3 is
  different: `none`, the two best order-0 candidates, and bcj-x86 / bcj-arm64 when the sample looks like machine
  code (≥ 0.4% E8/E9 bytes, or ≥ 2% aligned BL words) are each compressed with vulp-lz at a fast level, and the
  smallest real output wins under the same 1/64 rule. The ROUTING record keeps both sets of numbers.
- Same input and same options give a byte-identical archive (the harness checks this). Encrypted archives differ
  every time, by design (salt, nonces).
- mtime is stored to the nanosecond and restored with `os.utime(ns=...)`.
- **Memory** (measured, Linux, see BENCHMARKS.md): peak RSS is bounded by the chunk size, not the file size. With
  64 MiB chunks, about 250 MiB to create and about 205 MiB to extract, from 256 MiB inputs to 1 GiB, and the same
  shape at 4 GiB.

## Appending

Appending needs no format change: any reader that opens the original opens the result. The appended archive is

```
[header, as it was][old chunk frames, as they were][new chunk frames][new index frame][new footer]
```

- The header and the old frames are kept byte for byte, so `spec_version` still names the revision that *created* the
  archive. Chunk numbers do not change, so old extents stay valid. Only the index and the footer are replaced.
- **Encrypted archives** are extended with the same password, salt and keys; every new frame gets its own random nonce.
  Append can neither add encryption to an archive nor remove it.
- **What a writer must refuse.** A reader ignores optional things it does not know. A writer must not, because they may
  describe the bytes it is about to change. An unknown optional feature bit, header field, digest kind or index record
  (critical or not) therefore stops an append. Chunks whose coder or filter is unknown are fine: they are only carried over.

What `vfa a` (`Writer2(base=...)`) does:

- **The original is never edited in place.** The new archive is written to `NAME.vfa.*.tmp` in the same folder, flushed
  to disk, and then takes the original's place in one step. If anything fails or is interrupted before that, the
  original is unchanged; only a killed process or a power cut leaves the `.tmp` file behind, and it can be deleted. The
  price is free space for a second copy, and copying the old chunks.
- The old archive's SHA-256 digest is checked during the copy. A mismatch stops the append.
- **An added path replaces** the old entry of exactly that path, so an archive never collects duplicates. The replaced data
  is no longer listed or extracted, but its bytes **stay in the old chunks**: append never frees space and is not a way
  to erase a file. A hardlink to a replaced file becomes a file of its own that keeps the old content.
- **Unchanged data is reused** (unless `--no-dedup` or encrypted): a new chunk with the size and CRC32 of an old one is
  compared with it after decoding, and not stored again if equal. So appending a folder again to a non-solid archive
  stores only the files that changed. Finer dedup (content-defined segments) works among the added files only, since
  the old archive's segment fingerprints are not stored.
- The compression options are those of `vfa c`, with the same defaults; they apply to the new chunks only. The
  archive does not record the options it was created with, so an archive made with `--method cm` needs it again here.
- **Recovery data** is computed again for the whole new archive, with the percentage it had; `--recovery` changes that, and
  `--recovery 0` leaves it out. An append is refused while the recovery data is damaged at its end (`vfa r` or `vfa rr` first).
- Refused: SFX/SFI and signed executables (append to the plain `.vfa` and pack again), and additions that would make
  the archive unextractable (unsafe paths, or a path that is both a file and a directory).

## Checkpoint and restart

`vfa c NAME.vfa ... --checkpoint` (`CheckpointWriter`) keeps finished chunks while it packs. If it is killed, the same command
continues. The format does not change: an interrupted and continued archive is the same, byte for byte, as one made in one go
(encrypted ones differ in their random salt and nonces, as always).

Two files, readable only by their owner, stand next to the archive until it is finished. `NAME.vfa` itself appears, or is replaced, in one step at the end.

- `NAME.vfa.checkpoint`: the header, then chunk frames exactly as they go into the archive.
- `NAME.vfa.checkpoint-log`: `VFA2CKP1`, then records `u32 length, u32 CRC32, body`. The first body holds the compression options,
  each later one a chunk: the SHA-256 of its original bytes, the place, length and SHA-256 of its frame, and its ROUTING entry.

**How it continues.** All input is read again from the start and cut into chunks as if for the first time. A chunk whose original
bytes have a record is taken from the checkpoint; any other is compressed. Nothing is decided by file names, sizes or times, so:

- The archive holds the files as they are when the pack is *continued*. Changed, added and removed files need no special care.
  With `--solid`, a changed length shifts the chunks after it, and those are compressed again.
- If all input is unchanged, the checkpoint simply grows into the archive. Otherwise the chunks still needed are copied into a new file
  (`NAME.vfa.checkpoint-new`) at the end, which needs free space for a second copy. The log says so before that file is made.
- With `--recovery`, the finished archive is always copied to that file first: the packets go in front of the archive, and moving it
  inside the checkpoint would lose the saved chunks if that were interrupted.
- Continuing costs reading and hashing what was done already, not compressing it. A chunk that was not finished is lost: up to one per
  thread.

**What is checked.** A frame is used only if its SHA-256 is right; otherwise the chunk is made again. A torn end of the log is cut
off. Both files are flushed to the disk every 30 seconds, so a power cut costs little more than that. Other options than at the
start are refused by name (`--threads` and `--max-ram-mib` may change). A lock keeps two processes off one archive.

**Encrypted archives.** Continuing needs the same password and uses the same salt and keys; every new frame gets its own random
nonce. Log bodies are `nonce, AES-256-GCM(body)` under a key of their own, HKDF-SHA256(index_key, info="VFA2 checkpoint v1"), with
the record number (u64) as associated data, so the log does not give away hashes of the content. Each saved frame is used at most once: equal
chunks stay indistinguishable. A pack started without a password cannot be continued with one, or the other way round.

To give up an interrupted pack, delete the files. `vfa a` has no checkpoints: it starts over, and the archive stays as it was.

## Recovery data

Optional (`vfa c --recovery PERCENT`, or `vfa rr` for an existing archive). Extra data from which damaged parts of the archive
can be computed again, bit for bit:

```
[program][recovery packets][manifest][archive]          program and manifest: only in an SFX or SFI
```

**Why in front.** Every VFA2 reader, from the first one on, finds the archive from the end of the file and skips whatever is
in front of it. So older versions list, test and extract an archive with recovery data as if it had none (and those that
can append refuse to, as they do for an SFX). The archive itself does not change by a byte: its digest, signature layout
and offsets stay valid, and removing the packets gives back the plain archive. The data covers the archive as it is
stored, so an encrypted archive is repaired without its password, and the packets reveal nothing that the encrypted bytes
do not. And a download that breaks off loses the end of the file, not the recovery data.

**Blocks and groups.** The archive, header to footer, `L` bytes, is cut into `n = ceil(L / B)` blocks of `B = 2^b` bytes
(9 ≤ b ≤ 15); the last one is padded with zeros for the computation. Block `i` belongs to group `i mod G`, as its data
block number `floor(i / G)`. Every group counts as `K = ceil(n / G)` data blocks; one that a smaller group lacks is zeros.
Each group has `M` parity blocks, `K + M ≤ 255`. Neighbouring blocks are in different groups, so damage in one place is
shared among all of them: **any `M · G − 1` blocks' length of damage in one place can be repaired, wherever it is**, in the
archive, the packets or both. (If the damage takes every packet of a very small archive, the archive itself is whole.)
Scattered damage can be repaired as long as no group loses more blocks than it has parity blocks left.

**Parity.** Arithmetic in GF(2^8) with the polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d). Byte `j` of parity block `r` is the
sum (xor) over the data blocks `c` of `D_c[j] / ((255 − r) xor c)`. This is a Cauchy matrix: any `e` lost data blocks can be
computed from the other data blocks and any `e` parity blocks of the group.

**Packets.** `M · G` packets of equal size, in order of their number. Packet `p` has parity block `floor(p / G)` of group
`p mod G`:

| size | field | rule |
|---|---|---|
| 4 | magic | `VFR1` |
| 1, 1, 1 | u8 K, u8 M, u8 b | as above |
| 1 | u8 percent | what the writer was asked for; `vfa a` uses it again |
| 4 | u32 G | at most n |
| 8 | u64 p | |
| 66 | footer | a copy of the archive's footer: `L`, the SHA-256 digest, and which archive this belongs to |
| 2 | reserved | 0 |
| 4 · K | K × u32 | CRC32 of each data block of this group, with its padding |
| B | parity block | |
| 4 | u32 CRC32 | over everything before it |
| 4 | u32 packet size | |
| 5 | end magic | `/VFR1` |

A packet whose fields do not fit together (`G > n`, `K ≠ ceil(n / G)`, a damaged footer, a wrong CRC32) is ignored. Every packet
describes the whole set, so any one that is left is enough to find out how the file was laid out.

**Writer.** With percentage `P`: at most `floor(25500 / (100 + P))` data blocks in a group, `M = ceil(K · P / 100)` but at
least 2, and blocks from 512 bytes to 32 KiB, as small as possible while the packets' other fields stay below a quarter of a
block and there are at most 16 groups. Readers accept any values within the rules. In practice 5% costs 5.5 to 6% of a large
archive, and relatively more below about 100 KB.

**Readers** look only at the packet directly before the archive (or its manifest) to know that there is recovery data. `vfa t`
checks all packets.

**Repair** (`vfa r`) never changes the damaged file; it writes a second one.
1. It searches the file for packets. The first good one decides which set it is: an archive stored inside this one may have
   packets of its own, but they come later.
2. It looks for every block, by its CRC32, where the archive should be: after the packets or a manifest, and counted back from
   the end of the file. So it also copes with a file whose beginning or end is missing, or in which bytes were lost or inserted
   in one place.
3. It computes the lost blocks, then writes the packets anew. The result must match the SHA-256 digest in the footer;
   otherwise it is deleted. So a repair gives back exactly the original archive, or an error.

**Limits.** The program and the manifest of an SFX or SFI are not covered; they are copied as they are, and damage to them does
not prevent the repair of the archive. (The copy of the program's PyInstaller cookie that `pack_sfi` puts after some archives is
made anew if it is damaged or cut off.) If more is damaged than can be repaired, nothing is written. Recovery data is against accidents: like the digest, anyone who changes an archive
can make it anew (see the next section).

**Cost** (measured, 2 GB, 4 cores, `--recovery 5`): 2.4 s more to create, 9 s to repair 90 MB of damage, and about 128 MiB of
memory at most. Above 100 MB or so, the size of the archive makes no difference to the memory, apart from 4 bytes per block
during a repair.

## What the checks do and do not protect against

- The CRCs and the SHA-256 digest detect **accidents**: bit rot, truncation, bad downloads, codec bugs.
- They do **not** prove who made the archive. The digest is stored inside the file, so anyone who edits the file
  can recompute it. Authenticity comes from:
  - encryption (AES-GCM fails on any edit without the password), or
  - signing the final installer with Authenticode, which VFA2 now survives.

## Minimal archive, annotated

`printf 'hi\n' > hi.txt` with mtime 1760140800 and mode 0o666, then
`vfa c min.vfa hi.txt --format vfa2 --method stored` gives 279 bytes. (Without `--method stored`, tANS cannot shrink
3 bytes, so the chunk is still stored, but the index gains a ROUTING record saying so.)

```
00000000: 5646 4132 3200 0300 0100 0000 0000 0000  VFA22...........
00000010: 0000 0000 0000 0000 0000 0000 0000 0000  ................
00000020: 0000 0000 0000 0000 0000 0000 0000 3196  ..............1.
00000030: 3ef9 5643 4b32 0000 0000 0000 0300 0000  >.VCK2..........
00000040: 0000 0000 0300 0000 7a7a 6fed aeb3 c9f4  ........zzo.....
00000050: 6869 0a56 4958 3200 0000 0000 0064 0000  hi.VIX2......d..
00000060: 0000 0000 0064 0000 0082 2012 4b49 989a  .....d.... .KI..
00000070: f656 4944 3201 0000 0032 0000 0000 0000  .VID2....2......
00000080: 0003 0000 0000 0000 007a 7a6f ed00 0001  .........zzo....
00000090: 0000 0000 0006 0068 692e 7478 74b6 0100  .......hi.txt...
000000a0: 0000 9ee9 6800 0000 0000 0000 0003 0000  ....h...........
000000b0: 0000 0000 0000 0000 0001 0000 0000 0000  ................
000000c0: 0000 0000 0000 0000 0003 0000 0000 0000  ................
000000d0: 0000 0000 0053 0000 0000 0000 0082 0000  .....S..........
000000e0: 0000 0000 0017 0100 0000 0000 0001 27f6  ..............'.
000000f0: a3c0 8967 21dc 9226 7886 1386 7e1c 605a  ...g!..&x...~.`Z
00000100: f7cf 5886 3d79 0579 48f9 f609 f5f1 1f01  ..X.=y.yH.......
00000110: 67fe 2f56 4641 32                        g./VFA2
```

| bytes | field |
|---|---|
| **Header** | |
| `00–03` | `VFA2` |
| `04–05` | header_size 50 |
| `06–07` | spec_version 3 |
| `08–09` | min_reader 1 |
| `0a–11` | required / optional features: 0 |
| `12–2d` | KDF / AEAD / salt: unused (zeros) |
| `2e–31` | header CRC32 |
| **Chunk frame 0** | |
| `32–35` | `VCK2` |
| `36` | coder 0 (stored) |
| `37` | filter 0 (none) |
| `38` | flags 0 |
| `39` | reserved |
| `3a–3b` | params_len 0 |
| `3c–43` | raw_size 3 |
| `44–47` | payload_size 3 |
| `48–4b` | raw CRC32 = CRC32(`hi\n`) |
| `4c–4f` | frame-header CRC32 |
| `50–52` | `hi\n` |
| **Index frame** | |
| `53–56` | `VIX2` |
| `57–5c` | coder / filter / flags / reserved / params_len: 0 |
| `5d–64` | raw_size 100 |
| `65–68` | payload_size 100 |
| `69–6c` | index CRC32 |
| `6d–70` | frame-header CRC32 |
| **Index payload** | |
| `71–74` | `VID2` |
| `75–78` | 1 chunk |
| `79–8e` | chunk record: offset 0x32, size 3, CRC, coder 0, filter 0 |
| `8f–92` | 1 entry |
| `93–96` | type file, reserved, path_len 6 |
| `97–9c` | `hi.txt` |
| `9d–a0` | mode 0o666 |
| `a1–a8` | mtime 0x68E99E00 |
| `a9–ac` | mtime_ns 0 |
| `ad–b4` | size 3 |
| `b5–b8` | meta_len 0 |
| `b9–bc` | 1 extent |
| `bd–d0` | extent: chunk 0, offset 0, length 3 |
| `d1–d4` | 0 records |
| **Footer** | |
| `d5–dc` | index_offset 0x53 |
| `dd–e4` | index_frame_len 130 |
| `e5–ec` | archive_len 279 |
| `ed` | digest kind 1 (SHA-256) |
| `ee–10d` | digest |
| `10e–111` | footer CRC32 |
| `112–116` | `/VFA2` |

## Known limits of revision 10

- **vulp-lz is a zstd-class coder, not an LZMA-class one.** Its sequences are tANS-coded per stream with no context
  modelling, so on text it stays a few percent behind xz -9e (see BENCHMARKS.md). `--method cm` closes that gap
  (about 20% below xz -9e on text), at about 1 MB/s in both directions.
- **vulp-cm decodes as slowly as it encodes**, and needs as much memory (55 MiB at the default table size,
  220 MiB at `--level 7`+). It never helps already-compressed data (installers, media), which the writer then keeps
  on vulp-lz.
- **vulp-stl covers binary STL, vulp-obj OBJ, vulp-3mf 3MF, vulp-mesh binary PLY, and vulp-scene binary FBX and GLB only.** Other 3D
  formats (text STL, text PLY, text FBX, glTF in several files) use the ordinary coders.
- **vulp-scene does not make pictures inside FBX and GLB files smaller** (many GLB files are mostly pictures), nor GLB models
  packed with Draco or meshopt. Triangles without vertex numbers are coded as plain vertices. An FBX file that is cut short is left to
  the ordinary coder.
- **vulp-mesh gains little on Gaussian splats** (about 4%), whose numbers are mostly noise; packed (compressed) splats stay
  with the ordinary coder. It does not notice positions that were rounded to a decimal grid, which costs up to a third of
  the possible size for some models.
- **vulp-3mf helps only with ZIP members that it can make again**, those written by zlib or miniz at the usual settings.
  Members written by other compressors (.NET, 7-Zip, zlib-ng) stay as they are in the file.
- **vulp-obj gains little on numbers with 16 or 17 digits** that are not f32 values: it stores them as text.
- **The `text` filter (id 5) is not implemented.** vulp-cm's word and column models cover what it was meant to do;
  it stays reserved.
- **Small or sparse blocks fall back to RAW:** the TANS frequency table is stored densely up to the highest symbol
  present (≤ 256 entries, 1–2 bytes each), about 0.2% of a 128 KiB block.
- **Recovery data covers the archive only**, not the program of a self-extractor, and is not used while extracting: a damaged
  archive is repaired first (`vfa r`).
- **Append rewrites the file** (see *Appending*) and never reclaims the space of replaced files.
- The container code (framing, index, CRCs) is Python; the codecs are C. Without the `_vulp` extension VFA2
  decodes with `vulp_ref.py`, correctly but at roughly 1 MB/s (vulp-cm: a few KB/s; vulp-stl, vulp-obj, vulp-3mf, vulp-mesh and vulp-scene: about 20 KB/s).
- **Path/metadata rules are VFA1's:** see VFA1.md, "Reader guarantees", items 5–7.
