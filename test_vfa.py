# Copyright (C) 2025 TG11  -  AGPL-3.0-or-later (see LICENSE)
#!/usr/bin/env python3
"""
VFA correctness harness (VFA1 and VFA2). No pytest needed:

    python test_vfa.py                  # both formats, everything except the 4 GiB tests (several minutes)
    python test_vfa.py --format vfa2    # one format: vfa1 | vfa2 | all (default)
    python test_vfa.py --quick          # smaller fuzz run
    python test_vfa.py --big            # also the >4 GiB single-file tests (needs ~13 GB free, slow)
    python test_vfa.py --fuzz 5000      # more fuzz cases per archive (default 600)
    python test_vfa.py --only fuzz,ra   # groups: roundtrip,sample,encrypt,append,ra,refuse,paths,fuzz,determinism,sfx,signed,
                                        #         codec,native,lz,cm,stl,obj,3mf,ply,fbx,glb,dedup,checkpoint,recovery,create,big

What "pass" means:
  roundtrip     every file comes back byte-identical (all methods x solid/non-solid, multi-block, edge-case files)
  fuzz          a corrupted/truncated archive either raises VFAError or extracts byte-identical output:
                never another exception (crash), never a hang, never different bytes
  ra            one small member extracted from the middle of a large archive touches only its own blocks
  refuse        unknown version / flags / extension records / methods / entry types are refused by name
  determinism   same input + options -> byte-identical archive
  codec         (VFA2) C codec == pure-Python reference bit for bit; every filter round-trips; corrupt tANS data is
                refused by both decoders; the segmented filter is parsed strictly
  native        (VFA2) the C codec built by every available compiler at -O0 and -O3 (MSVC /Od and /O2 on Windows)
                gives identical output; no float/double in the codec source (C and Python, AST-checked); no
                floating-point instruction in the compiled object; sanitizer (ASan+UBSan) fuzz of the C decoder
  recovery      (VFA2) damage within the promised limits is repaired to the same bytes, everything else is refused
  create        jobs of the creation window: names, options, encryption, failure and cancelling; with a display, the window too
Failing fuzz inputs are saved to ./fuzz_failures/ for reproduction.
"""
import itertools, os, re, sys, io, json, struct, shutil, hashlib, random, tempfile, subprocess, pathlib, time, contextlib, traceback, argparse
import multiprocessing as mp
from typing import Tuple

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import vfa_extract as vx

PY = sys.executable
FAILS = []; SKIPS = []

def check(name, cond, extra=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"   {extra}" if extra and not cond else ""), flush=True)
    if not cond: FAILS.append(name)
    return cond

def skip(name, why):
    print(f"SKIP  {name}   ({why})", flush=True); SKIPS.append(name)

# ---------------------------------------------------------------- helpers

def vfa(*argv, cwd=None, env=None, expect=0):
    """Run vfa.py in a subprocess (exactly what a user runs). Returns CompletedProcess."""
    e = dict(os.environ); e.update(env or {})
    r = subprocess.run([PY, str(HERE / "vfa.py"), *map(str, argv)], capture_output=True, text=True, cwd=cwd, env=e)
    if expect is not None and r.returncode != expect:
        print(f"      vfa {' '.join(map(str, argv))} -> exit {r.returncode}\n      {r.stdout[-400:]}{r.stderr[-800:]}")
    return r

def tree(d):
    """{relative posix path: sha256} for files, plus '<dir>/' markers for directories."""
    d = pathlib.Path(d); out = {}
    for p in d.rglob("*"):
        rel = p.relative_to(d).as_posix()
        out[rel + "/" if p.is_dir() else rel] = "" if p.is_dir() else hashlib.sha256(p.read_bytes()).hexdigest()
    return out

def same_tree(a, b):
    ta, tb = tree(a), tree(b)
    if ta == tb: return True, ""
    diff = sorted(set(ta.items()) ^ set(tb.items()))[:6]
    return False, f"differs: {diff}"

def make_corpus(root: pathlib.Path):
    """The edge-case corpus from the M2 list (the exe comes from the running Python)."""
    rnd = random.Random(1234)
    (root / "nested/deeper/deepest").mkdir(parents=True); (root / "emptydir").mkdir()
    (root / "empty.bin").write_bytes(b"")
    (root / "one.bin").write_bytes(b"\x7f")
    (root / "repetitive.txt").write_bytes(b"All work and no play makes VFA a dull archiver.\n" * 100_000)
    (root / "random.bin").write_bytes(rnd.randbytes(3 * 1024 * 1024))
    (root / "allbytes.bin").write_bytes(bytes(range(256)) * 257)
    text = ("Grüße aus Zürich - 日本語のテキスト - Ελληνικά - русский - العربية - emoji 🦊🐟\n"
            "The quick brown fox jumps over the lazy dog. 0123456789\n") * 3000
    (root / "utf8.txt").write_text(text, encoding="utf-8")
    (root / "utf16.txt").write_text(text, encoding="utf-16")
    rows = ["id,timestamp,sensor,value,flag"] + [f"{i},{1700000000 + i * 7},{'ABCD'[i % 4]},{rnd.gauss(20, 5):.4f},{i % 3 == 0}" for i in range(60_000)]
    (root / "data.csv").write_text("\n".join(rows) + "\n", encoding="utf-8")
    shutil.copyfile(sys.executable, root / "program.exe")
    (root / "nested/deeper/deepest/note.txt").write_text("deep\n")
    (root / "nested/unicode_éè_日本.txt").write_text("unicode name\n", encoding="utf-8")
    (root / "block_exact.bin").write_bytes(rnd.randbytes(4096 * 3))       # exactly 3 blocks at --block-exp 12
    (root / "block_plus1.bin").write_bytes(rnd.randbytes(4096 * 3 + 1))
    return root

def extract_cmp(arc, src_dir, work, *extra, env=None, label=""):
    out = work / ("out_" + hashlib.md5(str(arc).encode()).hexdigest()[:8])
    shutil.rmtree(out, ignore_errors=True)
    r = vfa("x", arc, "-o", out, *extra, env=env)
    if r.returncode != 0: return False, r.stderr[-300:]
    return same_tree(src_dir, out / src_dir.name)

# ---------------------------------------------------------------- a tiny independent writer (follows VFA1.md)

def raw_archive(path, files, *, solid=False, method=0, frame_method=None, version=1, extra_flags=0, tocx=True,
                extra_tocx=(), entry_type=0, toc_trailing=b"", encrypt=None):
    """Write a VFA1 archive by hand from the spec, so tests can produce what vfa.py never would.
    files: list of (path, bytes). method 0 stores data as-is; frame_method overrides the method byte everywhere."""
    import vfa as V
    meth = method if frame_method is None else frame_method
    flags = (vx.F_SOLID if solid else 0) | (vx.F_TOCX if tocx else 0) | extra_flags
    hdr = V.HeaderV1(); hdr.version = version; hdr.flags = flags; hdr.default_method = meth
    out = bytearray(hdr.pack()); recs = []; toc = V.TOC()
    def put(data):
        comp = V.compress_block(method, 1, data) if frame_method is None else data
        recs.append((len(out), len(comp), len(data), meth, vx.crc32(data)))
        out.extend(struct.pack("<IB", len(comp), meth)); out.extend(comp)
        return (len(recs) - 1, len(data), len(comp), meth)
    if solid:
        stream = b"".join(d for _, d in files); pos = 0
        for p, d in files:
            toc.entries.append(V.FileEntry(p, 0o644, 1_700_000_000, len(d), [], pos, entry_type)); pos += len(d)
        if stream: put(stream)
    else:
        for p, d in files:
            e = V.FileEntry(p, 0o644, 1_700_000_000, len(d), [], 0, entry_type)
            if d: e.blocks.append(put(d))
            toc.entries.append(e)
    body = toc.pack(solid)
    if tocx:
        recs_b = struct.pack("<I", len(recs)) + b"".join(vx.BLOCK_REC.pack(o, c, u, m, vx.BF_CRC, k) for o, c, u, m, k in recs)
        rec_list = [(vx.TX_TOCCRC, vx.TXF_CRITICAL, struct.pack("<I", vx.crc32(body))),
                    (vx.TX_BLOCKS, vx.TXF_CRITICAL, recs_b), *extra_tocx]
        body += vx.TOCX_MAGIC + struct.pack("<I", len(rec_list)) + b"".join(struct.pack("<HHI", t, f, len(b)) + b for t, f, b in rec_list)
    body += toc_trailing
    toc_off = len(out); out += body
    digest = hashlib.sha256(bytes(out)).digest()
    out += struct.pack("<QIB", toc_off, len(body), vx.H_SHA256) + digest + vx.END_MAGIC
    pathlib.Path(path).write_bytes(bytes(out))
    return path

def open_extract(path, dest, password=None, verify=True, members=None):
    with vx.open_container(str(path)) as c:
        if verify and c.verify_digest() is False: raise vx.VFAError("digest mismatch")
        c.unlock(password)
        return c.extract(str(dest), members=members)

# ---------------------------------------------------------------- test groups

def t_roundtrip(work, corpus):
    import vfa as V
    for m in V.NAME_TO_METHOD:
        for solid in (False, True):
            arc = work / f"rt_{m}_{'s' if solid else 'n'}.vfa"
            flags = ["--solid", "--solid-chunk-exp", "20"] if solid else ["--block-exp", "16"]
            r = vfa("c", arc, corpus.name, "--method", m, "--level", "3", *flags, cwd=corpus.parent)
            if not check(f"roundtrip create {m} {'solid' if solid else 'non-solid'}", r.returncode == 0, r.stderr[-300:]): continue
            check(f"roundtrip test   {m} {'solid' if solid else 'non-solid'}", vfa("t", arc).returncode == 0)
            ok, why = extract_cmp(arc, corpus, work)
            check(f"roundtrip bytes  {m} {'solid' if solid else 'non-solid'}", ok, why)
    arc = work / "rt_blocks12.vfa"
    vfa("c", arc, corpus.name, "--method", "zstd", "--block-exp", "12", cwd=corpus.parent)
    with vx.Container(str(arc)) as c:
        c.unlock(None)
        e = next(e for e in c.entries if e["path"].replace("\\", "/").endswith("block_exact.bin"))
        e2 = next(e for e in c.entries if e["path"].replace("\\", "/").endswith("block_plus1.bin"))
        check("block boundaries: exact multiple -> 3 blocks, +1 byte -> 4 blocks", len(e["blocks"]) == 3 and len(e2["blocks"]) == 4,
              f"{len(e['blocks'])}/{len(e2['blocks'])}")
    ok, why = extract_cmp(arc, corpus, work); check("roundtrip bytes  4 KiB blocks", ok, why)

def t_sample(work):
    src = HERE / "sample"
    if not src.is_dir(): skip("sample\\ round-trips", f"{src} not found (put the sample folder next to vfa.py)"); return
    stage = work / "sample_copy"; shutil.rmtree(stage, ignore_errors=True)
    shutil.copytree(src, stage / "sample", ignore=shutil.ignore_patterns("__pycache__"))
    for m, flags in (("zstd", []), ("zstd", ["--solid"]), ("xz", ["--solid"]), ("none", [])):
        arc = work / f"sample_{m}_{len(flags)}.vfa"
        vfa("c", arc, "sample", "--method", m, *flags, cwd=stage)
        ok, why = extract_cmp(arc, stage / "sample", work)
        check(f"sample\\ round-trip ({m}{' solid' if flags else ''})", ok, why)

def t_encrypt(work, corpus):
    env = {"VFA_TEST_PW": "correct horse ☃"}; kdf = ["--kdf-mem-kib", "8192", "--kdf-time", "1", "--kdf-parallel", "1"]
    for solid in (False, True):
        arc = work / f"enc_{solid}.vfa"
        vfa("c", arc, corpus.name, "--password-env", "VFA_TEST_PW", *kdf, *(["--solid"] if solid else []), cwd=corpus.parent, env=env)
        ok, why = extract_cmp(arc, corpus, work, "--password-env", "VFA_TEST_PW", env=env)
        check(f"encrypted round-trip ({'solid' if solid else 'non-solid'})", ok, why)
        out = work / "wrongpw"; shutil.rmtree(out, ignore_errors=True)
        r = vfa("x", arc, "-o", out, "--password-env", "VFA_TEST_PW", env={"VFA_TEST_PW": "wrong"}, expect=None)
        check(f"wrong password -> exit 5, nothing written ({'solid' if solid else 'non-solid'})",
              r.returncode == 5 and not any(p.is_file() for p in out.rglob("*")), f"exit {r.returncode}")
        r = vfa("l", arc, expect=None)
        check("encrypted list without password refuses", r.returncode != 0)

def t_append(work, corpus):
    extra = work / "extra_in"; shutil.rmtree(extra, ignore_errors=True); (extra / "more").mkdir(parents=True)
    (extra / "more/a.txt").write_text("appended\n"); (extra / "more/b.bin").write_bytes(os.urandom(70_000))
    env = {"VFA_TEST_PW": "pw"}
    for solid in (False, True):
        for enc in (False, True):
            tag = f"{'solid' if solid else 'non-solid'}{' encrypted' if enc else ''}"
            arc = work / f"app_{solid}_{enc}.vfa"
            pwf = ["--password-env", "VFA_TEST_PW"] if enc else []
            vfa("c", arc, corpus.name, *pwf, "--kdf-mem-kib", "8192", "--kdf-time", "1", *(["--solid"] if solid else []), cwd=corpus.parent, env=env)
            r1 = vfa("a", arc, "more", *pwf, cwd=extra, env=env); r2 = vfa("a", arc, "more/a.txt", *pwf, cwd=extra, env=env)
            out = work / "app_out"; shutil.rmtree(out, ignore_errors=True)
            r = vfa("x", arc, "-o", out, *pwf, env=env)
            ok = r1.returncode == 0 and r2.returncode == 0 and r.returncode == 0 and same_tree(corpus, out / corpus.name)[0] \
                and (out / "more/b.bin").read_bytes() == (extra / "more/b.bin").read_bytes()
            check(f"append twice + full round-trip ({tag})", ok, r1.stderr[-200:] + r2.stderr[-200:] + r.stderr[-200:])
            check(f"append: archive still tests OK ({tag})", vfa("t", arc, *pwf, env=env).returncode == 0)
            if enc:
                with vx.Container(str(arc)) as c:
                    check(f"append: TOC nonce generation advanced to 2 ({tag})", c.header["toc_gen"] == 2, str(c.header["toc_gen"]))
    # a VFA 1.0 archive (no block table) is upgraded on append
    leg = raw_archive(work / "legacy10.vfa", [("l/a.txt", b"hello " * 1000), ("l/b.txt", b"world")], solid=True, method=vx.M_ZLIB, tocx=False)
    r = vfa("a", leg, "more/a.txt", cwd=extra)
    with vx.Container(str(leg)) as c:
        c.unlock(None); st = c.test()
        check("append upgrades a VFA 1.0 solid archive to a block table", r.returncode == 0 and c.has_tocx and st["blocks"] == 2)

def t_random_access(work):
    big = work / "ra_src"; shutil.rmtree(big, ignore_errors=True); (big / "d").mkdir(parents=True)
    rnd = random.Random(7); needle = b"NEEDLE-" + rnd.randbytes(5000)
    for i in range(24):
        (big / f"d/f{i:02d}.bin").write_bytes(rnd.randbytes(4 * 1024 * 1024))
        if i == 12: (big / "d/f12_needle.bin").write_bytes(needle)
    for solid in (False, True):
        arc = work / f"ra_{solid}.vfa"
        vfa("c", arc, big.name, "--method", "zstd", "--level", "1", *(["--solid", "--solid-chunk-exp", "22"] if solid else []), cwd=big.parent)
        with vx.Container(str(arc)) as c:
            c.unlock(None); calls = []; orig = c.block_data
            c.block_data = lambda i, limit=None: (calls.append(i), orig(i, limit=limit))[1]
            out = work / "ra_out"; shutil.rmtree(out, ignore_errors=True)
            t0 = time.perf_counter(); c.extract(str(out), members=["ra_src/d/f12_needle.bin"]); dt = time.perf_counter() - t0
            got = (out / "ra_src/d/f12_needle.bin").read_bytes()
            check(f"random access ({'solid' if solid else 'non-solid'}): member byte-identical", got == needle)
            check(f"random access ({'solid' if solid else 'non-solid'}): decoded {len(calls)} of {len(c.blocks)} blocks in {dt*1000:.0f} ms",
                  len(calls) <= 2 and len(c.blocks) >= 20, f"blocks {calls}")
            check(f"random access ({'solid' if solid else 'non-solid'}): nothing else written",
                  [p.name for p in out.rglob("*") if p.is_file()] == ["f12_needle.bin"])

def t_refuse(work):
    def refused(name, path, needle, verify=True):
        try:
            open_extract(path, work / "refuse_out", verify=verify)
            return check(name, False, "was accepted")
        except vx.VFAError as e:
            return check(name, needle.lower() in str(e).lower(), f"message: {e}")
        except Exception as e:
            return check(name, False, f"crashed: {e!r}")
    f = [("r/a.txt", b"payload " * 100)]
    refused("refuse: header version 2", raw_archive(work / "v2.vfa", f, version=2), "version 2")
    refused("refuse: unknown header flag", raw_archive(work / "flag.vfa", f, extra_flags=1 << 9), "feature flags")
    refused("refuse: unknown critical TOC extension", raw_archive(work / "crit.vfa", f, extra_tocx=[(77, vx.TXF_CRITICAL, b"x")]), "extension type 77")
    try:
        open_extract(raw_archive(work / "opt.vfa", f, extra_tocx=[(78, 0, b"future")]), work / "opt_out")
        check("accept: unknown optional TOC extension is ignored", (work / "opt_out/r/a.txt").read_bytes() == f[0][1])
    except Exception as e: check("accept: unknown optional TOC extension is ignored", False, repr(e))
    refused("refuse: unknown compression method 99", raw_archive(work / "m99.vfa", f, frame_method=99), "method 99")
    refused("refuse: unknown entry type 9", raw_archive(work / "et9.vfa", f, entry_type=9), "entry type 9")
    refused("refuse: trailing bytes after the TOC", raw_archive(work / "trail.vfa", f, tocx=False, toc_trailing=b"junk"), "trailing")
    p = raw_archive(work / "vfa2.vfa", f); b = bytearray(p.read_bytes()); b[-5:] = b"/VFA2"; p.write_bytes(bytes(b))
    try: vx.Container(str(p)); check("refuse: VFA1 reader names a /VFA2 file as a different format", False, "accepted")
    except vx.VFAError as e: check("refuse: VFA1 reader names a /VFA2 file as a different format", "different vfa format" in str(e).lower(), str(e))
    refused("refuse: a VFA1 body behind a /VFA2 end magic is rejected by the VFA2 reader", p, "")

def t_paths(work):
    bad = ["../evil.txt", "/abs_evil.txt", "C:/drive_evil.txt", "a/../../evil2.txt", "ok/../../../evil3.txt"]
    if os.name == "nt": bad += ["CON", "nested/aux.txt", "file.txt:ads"]
    for p in bad:
        arc = raw_archive(work / "bad.vfa", [("fine.txt", b"x"), (p, b"evil")])
        dest = work / "jail" / "inner"; shutil.rmtree(work / "jail", ignore_errors=True); dest.mkdir(parents=True)
        try:
            open_extract(arc, dest); check(f"path refused: {p!r}", False, "was extracted")
        except vx.VFAError:
            outside = [q for q in (work / "jail").rglob("*") if q.is_file()]
            check(f"path refused before writing anything: {p!r}", not outside, str(outside))
        except Exception as e:
            check(f"path refused: {p!r}", False, f"crashed: {e!r}")
    import vfa as V
    ok = all(not V._safe_ads_name(n) for n in (":..\\..\\evil", ":a/b", "x:y", None)) and V._safe_ads_name(":Zone.Identifier:$DATA")
    check("Windows ADS names with path separators are rejected", ok)

def t_determinism(work, corpus):
    for m, flags in (("zstd", []), ("xz", ["--solid"]), ("none", [])):
        a1, a2 = work / "det1.vfa", work / "det2.vfa"
        vfa("c", a1, corpus.name, "--method", m, *flags, cwd=corpus.parent); vfa("c", a2, corpus.name, "--method", m, *flags, cwd=corpus.parent)
        check(f"determinism: same input -> identical archive ({m}{' solid' if flags else ''})", a1.read_bytes() == a2.read_bytes())
    # --threads N compresses blocks in parallel and decodes them in parallel on extract (the header records the
    # --threads hint, so VFA1 archives differ there; the round trip is what must hold)
    for flags in ([], ["--solid", "--solid-chunk-exp", "16"]):
        arc = work / "thr.vfa"; vfa("c", arc, corpus.name, "--block-exp", "16", "--threads", "4", *flags, cwd=corpus.parent)
        ok, why = extract_cmp(arc, corpus, work, "--threads", "4")
        check(f"--threads 4: round-trip ({' '.join(flags) or 'non-solid'})", ok, why)
    # the worker count is sized by the unit a worker holds: with --solid that is the solid chunk, not --block-exp
    import vfa as V, concurrent.futures as cf, contextlib, io
    pools = []; real_pool = V.ThreadPoolExecutor
    class Pool(cf.ThreadPoolExecutor):
        def __init__(self, max_workers=None, *a, **k): pools.append(max_workers); super().__init__(max_workers, *a, **k)
    def used(*flags):
        pools.clear(); V.ThreadPoolExecutor = Pool; cwd = os.getcwd(); os.chdir(corpus.parent)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                V.main(["c", str(work / "thrb.vfa"), corpus.name, "--threads", "8", "--log-level", "quiet", *flags])
        finally: V.ThreadPoolExecutor = real_pool; os.chdir(cwd)
        return pools[:]
    solid_pools, plain_pools = used("--solid", "--max-ram-mib", "64"), used("--max-ram-mib", "64")
    check("--threads: the RAM budget counts the solid chunk (64 MiB budget, 64 MiB chunks -> one worker)",
          solid_pools == [] and plain_pools == [8], f"solid {solid_pools}, non-solid {plain_pools}")
    # VFA1 uses only library codecs (zlib/lzma/zstd/...); the native-codec determinism tests are VFA2's 'native' group

def t_sfx(work, corpus):
    arc = work / "sfx.vfa"; vfa("c", arc, corpus.name, "--solid", cwd=corpus.parent)
    exe = work / "fake_sfx.exe"; exe.write_bytes(b"MZ" + os.urandom(5000) + arc.read_bytes())
    out = work / "sfx_out"; shutil.rmtree(out, ignore_errors=True)
    r = subprocess.run([PY, str(HERE / "sfx_stub.py"), "--from-file", str(exe), "-o", str(out)], capture_output=True, text=True)
    check("SFX stub extracts stub+archive", r.returncode == 0 and same_tree(corpus, out / corpus.name)[0], r.stderr[-300:])
    b = bytearray(exe.read_bytes()); b[len(b) // 2] ^= 0x10; exe.write_bytes(bytes(b))
    out2 = work / "sfx_out2"; shutil.rmtree(out2, ignore_errors=True)
    r = subprocess.run([PY, str(HERE / "sfx_stub.py"), "--from-file", str(exe), "-o", str(out2)], capture_output=True, text=True)
    check("SFX stub refuses a corrupted file and writes nothing", r.returncode != 0 and (not out2.exists() or not any(out2.rglob("*"))))

# ---------------------------------------------------------------- fuzzing

def _fuzz_worker(job):
    """Runs in a pool process. Returns (kind, detail). kind in refused / identical / WRONG / CRASH."""
    data, verify, password, want = job
    import vfa_extract as vxw
    vxw.set_logger(vxw.VLog("quiet"))
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        p = os.path.join(td, "f.vfa"); open(p, "wb").write(data)
        dest = os.path.join(td, "out")
        try:
            with vxw.open_container(p) as c:
                if verify and c.verify_digest() is False: raise vxw.VFAError("digest mismatch")
                c.unlock(password); c.extract(dest)
        except vxw.VFAError as e:
            return ("refused", str(e)[:80])
        except Exception:
            return ("CRASH", traceback.format_exc()[-600:])
        stray = [n for n in os.listdir(td) if n not in ("f.vfa", "out")]
        if stray: return ("ESCAPE", str(stray))
        if want is None: return ("accepted", "")           # structure fuzz: any self-consistent result is fine
        got = {}
        for root, _, files in os.walk(dest):
            for fn in files:
                fp = os.path.join(root, fn)
                got[os.path.relpath(fp, dest).replace("\\", "/")] = hashlib.sha256(open(fp, "rb").read()).hexdigest()
        return ("identical", "") if got == want else ("WRONG", f"{sorted(set(got.items()) ^ set(want.items()))[:3]}")

def mutate(data: bytes, rnd: random.Random) -> Tuple:
    b = bytearray(data); n = len(b); k = rnd.randrange(8)
    if k == 0: i = rnd.randrange(n); b[i] ^= 1 << rnd.randrange(8); d = f"bitflip@{i}"
    elif k == 1: i = rnd.randrange(n); b[i] = rnd.randrange(256); d = f"byte@{i}"
    elif k == 2: i = rnd.randrange(n); L = rnd.randint(2, 32); b[i:i + L] = rnd.randbytes(min(L, n - i)); d = f"run@{i}+{L}"
    elif k == 3: L = rnd.randrange(1, n); b = b[:L]; d = f"truncate@{L}"
    elif k == 4: i = rnd.randrange(n); L = rnd.randint(1, 64); del b[i:i + L]; d = f"delete@{i}+{L}"
    elif k == 5: i = rnd.randrange(n); b[i:i] = rnd.randbytes(rnd.randint(1, 64)); d = f"insert@{i}"
    elif k == 6: b += rnd.randbytes(rnd.randint(1, 64)); d = "append"
    else:   # aim at the footer/TOC end where the structure lives
        i = max(0, n - rnd.randint(1, 120)); b[i] ^= 1 << rnd.randrange(8); d = f"tailflip@{i}"
    return bytes(b), d

FAILDIR = HERE / "fuzz_failures"

_FUZZ_SRC: dict = {}                          # per pool process: archive path -> bytes (read once)

def fuzz_case(path, op):
    """The bytes of one fuzz case, rebuilt from a small description: ("t", L) = the first L bytes of the archive,
    ("m", seed) = one random mutation. Jobs carry only this description, so memory does not grow with the number
    of cases (holding every truncation of a 150 KB archive at once took 10.7 GiB)."""
    data = _FUZZ_SRC.get(path)
    if data is None: data = _FUZZ_SRC[path] = pathlib.Path(path).read_bytes()
    if op[0] == "t": return data[:op[1]], f"truncate@{op[1]}"
    return mutate(data, random.Random(op[1]))

def _fuzz_job(job):
    path, op, verify, password, want = job
    return _fuzz_worker((fuzz_case(path, op)[0], verify, password, want))

def run_jobs(jobs, labels, fn=None):
    """Run fuzz jobs in a process pool; a job that takes > 60 s is a HANG (the pool is replaced). At most a few jobs
    per worker are in flight at a time, so memory stays bounded however many cases there are."""
    fn = fn or _fuzz_worker
    ctx = mp.get_context("spawn"); nproc = min(4, os.cpu_count() or 2); window = 4 * nproc
    res = []; pool = ctx.Pool(nproc); pend = {}; nxt = 0
    try:
        for i in range(len(jobs)):
            while nxt < len(jobs) and nxt < i + window:
                pend[nxt] = pool.apply_async(fn, (jobs[nxt],)); nxt += 1
            try: res.append(pend.pop(i).get(timeout=60))
            except mp.TimeoutError:
                res.append(("HANG", labels[i])); pool.terminate(); pool = ctx.Pool(nproc)
                for k in list(pend): pend[k] = pool.apply_async(fn, (jobs[k],))
    finally:
        pool.terminate()
    return res

def run_fuzz(targets, want, n_cases, quick, rnd):
    """targets: (name, path, password, verify_modes). Every prefix truncation + n_cases random mutations each."""
    for name, path, pw, modes in targets:
        path = str(path); size = pathlib.Path(path).stat().st_size; _FUZZ_SRC.pop(path, None)
        for verify in modes:
            ops = [("t", L) for L in range(0, size, 1 if not quick else 7)] + [("m", rnd.getrandbits(64)) for _ in range(n_cases)]
            jobs = [(path, op, verify, pw, want) for op in ops]
            labels = [f"truncate@{op[1]}" if op[0] == "t" else fuzz_case(path, op)[1] for op in ops]
            t0 = time.perf_counter(); res = run_jobs(jobs, labels, _fuzz_job); dt = time.perf_counter() - t0
            bad = [(i, labels[i], r) for i, r in enumerate(res) if r[0] in ("WRONG", "CRASH", "HANG", "ESCAPE")]
            counts = {k: sum(1 for r in res if r[0] == k) for k in ("refused", "identical", "WRONG", "CRASH", "HANG", "ESCAPE")}
            tag = f"fuzz {name}, {'digest+CRC' if verify else 'CRC only (--no-verify)'}"
            if bad:
                FAILDIR.mkdir(exist_ok=True)
                for j, lab, r in bad[:20]:          # j: the job's own index (labels repeat, e.g. every "append")
                    fn = FAILDIR / f"{pathlib.Path(path).stem}_{'v' if verify else 'nv'}_{j}.vfa"
                    fn.write_bytes(fuzz_case(path, ops[j])[0]); print(f"      {r[0]} {lab}: {r[1][:300]}  -> {fn.name}")
            check(f"{tag}: {len(jobs)} cases in {dt:.0f}s {counts}", not bad)

def t_fuzz(work, n_cases, quick):
    import vfa as V
    rnd = random.Random(20261011)
    files = [("z/a.txt", b"alpha " * 300), ("z/b.bin", bytes(range(256)) * 9), ("z/empty", b""), ("z/c.txt", b"gamma\n" * 50)]
    want = {p: hashlib.sha256(d).hexdigest() for p, d in files}
    targets = [
        ("stored, non-solid (CRC is the only check)", raw_archive(work / "fz_none.vfa", files, method=vx.M_NONE), None, (True, False)),
        ("zstd, non-solid", raw_archive(work / "fz_zstd.vfa", files, method=vx.M_ZSTD), None, (True, False)),
        ("xz, solid", raw_archive(work / "fz_xz.vfa", files, method=vx.M_XZ, solid=True), None, (True, False)),
        ("lz4, solid", raw_archive(work / "fz_lz4.vfa", files, method=vx.M_LZ4, solid=True), None, (True, False)),
        ("VFA 1.0 layout (no CRCs), zlib", raw_archive(work / "fz_legacy.vfa", files, method=vx.M_ZLIB, tocx=False), None, (True,)),
    ]
    zc = work / "fz_src"; shutil.rmtree(zc, ignore_errors=True)
    for p, d in files: (zc / p).parent.mkdir(parents=True, exist_ok=True); (zc / p).write_bytes(d)
    encp = work / "fz_enc.vfa"
    vfa("c", encp, "z", "--method", "zstd", "--password-env", "PW", "--kdf-mem-kib", "1024", "--kdf-time", "1", "--kdf-parallel", "1",
        cwd=zc, env={"PW": "pw"})
    targets.append(("AES-GCM encrypted, zstd", encp, "pw", (True,)))

    run_fuzz(targets, want, n_cases, quick, rnd)

    # documented limitation, measured: VFA 1.0 archives without --verify have no per-block check
    data = pathlib.Path(targets[4][1]).read_bytes(); jobs = []
    for _ in range(n_cases):
        m, d = mutate(data, rnd); jobs.append((m, False, None, want))
    res = run_jobs(jobs, ["legacy"] * len(jobs)); faildir = HERE / "fuzz_failures"
    wrong = sum(1 for r in res if r[0] == "WRONG"); crash = sum(1 for r in res if r[0] in ("CRASH", "HANG"))
    for j, r in enumerate(res):
        if r[0] in ("CRASH", "HANG"):
            faildir.mkdir(exist_ok=True); fn = faildir / f"legacy_nv_{j}.vfa"; fn.write_bytes(jobs[j][0])
            print(f"      {r[0]}: {r[1][-400:]}  -> {fn.name}")
    check(f"fuzz VFA 1.0 layout with --no-verify: no crash/hang (silently wrong output in {wrong}/{len(jobs)} cases - "
          "expected: 1.0 archives rely on the digest, never skip it for them)", crash == 0)

# ---------------------------------------------------------------- the 4 GiB+ file

def peak_rss_of(p: subprocess.Popen) -> int:
    """Peak resident memory of a finished child, in bytes (0 if unknown)."""
    if os.name == "nt":
        import ctypes, ctypes.wintypes as w
        class PMC(ctypes.Structure):
            _fields_ = [("cb", w.DWORD), ("PageFaultCount", w.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t),
                        ("WorkingSetSize", ctypes.c_size_t), ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPagedPoolUsage", ctypes.c_size_t), ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]
        pmc = PMC(); pmc.cb = ctypes.sizeof(PMC)
        if ctypes.windll.psapi.GetProcessMemoryInfo(w.HANDLE(int(p._handle)), ctypes.byref(pmc), pmc.cb):
            return pmc.PeakWorkingSetSize
        return 0
    import resource
    return resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss * 1024   # max over all children so far

def run_peak(cmd, cwd=None, env=None):
    """Run cmd; return its own peak RSS in bytes (0 if unknown). Linux: GNU time (a child's ru_maxrss would include
    this harness's forked memory, and RUSAGE_CHILDREN is a max over all children). Windows: PeakWorkingSetSize."""
    if sys.platform.startswith("linux") and os.path.isfile("/usr/bin/time"):
        fd, rf = tempfile.mkstemp(); os.close(fd)
        try:
            subprocess.run(["/usr/bin/time", "-q", "-f", "%M", "-o", rf, *cmd], cwd=cwd, env=env)
            kb = pathlib.Path(rf).read_text().split()
            return int(kb[-1]) * 1024 if kb else 0
        finally: os.unlink(rf)
    p = subprocess.Popen(cmd, cwd=cwd, env=env); p.wait()
    return peak_rss_of(p)

def t_big(work, fmt="vfa1"):
    size = (4 << 30) + 123_457                          # > 4 GiB and not block-aligned
    src = work / "big"; shutil.rmtree(src, ignore_errors=True); src.mkdir()
    f = src / "huge.bin"; rnd = random.Random(99); h = hashlib.sha256()
    text = (b"The quick brown fox jumps over the lazy dog. " * 12000)[: 1 << 19]
    with open(f, "wb") as fw:                           # every MiB: 512 KiB random + 512 KiB text -> roughly 2:1
        left = size; i = 0
        while left:
            blk = (os.urandom(1 << 19) + struct.pack("<Q", i) + text[8:])[:left]
            fw.write(blk); h.update(blk); left -= len(blk); i += 1
    want = h.hexdigest()
    # measure the real interpreter, not the venv launcher (which would report its own few MiB)
    import site
    real_py = getattr(sys, "_base_executable", PY) or PY
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([*site.getsitepackages(), str(HERE)]))
    for flags in ([], ["--solid"]):
        arc = work / "big.vfa"
        codec = ["--method", "zstd", "--level", "3"] if fmt == "vfa1" else ["--format", "vfa2"]
        rss_c = run_peak([real_py, str(HERE / "vfa.py"), "c", str(arc), "big", *codec, *flags], cwd=work, env=env)
        out = work / "big_out"; shutil.rmtree(out, ignore_errors=True)
        rss_x = run_peak([real_py, str(HERE / "vfa.py"), "x", str(arc), "-o", str(out)], env=env)
        g = hashlib.sha256()
        with open(out / "big/huge.bin", "rb") as fr:
            for b in iter(lambda: fr.read(1 << 24), b""): g.update(b)
        check(f"{fmt} 4 GiB+ file round-trip ({'solid' if flags else 'non-solid'}); archive {arc.stat().st_size / 2**20:.0f} MiB, "
              f"peak RSS create {rss_c / 2**20:.0f} MiB / extract {rss_x / 2**20:.0f} MiB", g.hexdigest() == want)
        shutil.rmtree(out, ignore_errors=True); arc.unlink()
    shutil.rmtree(src, ignore_errors=True)

# ================================================================ VFA2 (VFA2.md)

def build2(path, files, *, dirs=("z",), records=(), index_mut=None, extra_entries=(), **kw):
    """Write a VFA2 archive with vfa2.Writer2; index_mut(raw_index) lets a test hand-edit the index while every
    CRC and the digest stay valid (so the parser itself is exercised, not just the checksums)."""
    import vfa2 as V2
    class W(V2.Writer2):
        def _index_bytes(self, records=()):
            raw = super()._index_bytes(records)
            return index_mut(raw) if index_mut else raw
    with open(path, "wb") as f:
        w = W(f, **kw)
        for d in dirs: w.add_dir(d, 0o755, 1_700_000_000)
        for p, d in files: w.add_file(p, 0o644, 1_700_000_000, d)
        for et, p in extra_entries: w._entry(et, p, 0o644, 1_700_000_000)
        w.close(records)
    return pathlib.Path(path)

def refoot2(b) -> bytes:
    """Recompute the digest and footer CRC after a test edited bytes before the footer."""
    import vfa2 as V2
    b = bytearray(b); fs = len(b) - V2.FOOTER_SIZE
    off, ilen, alen, kind, _ = V2.FOOT.unpack(bytes(b[fs:fs + V2.FOOT.size]))
    body = V2.FOOT.pack(off, ilen, alen, kind, hashlib.sha256(bytes(b[:fs])).digest())
    b[fs:fs + V2.FOOT.size + 4] = body + struct.pack("<I", V2.crc32(body))
    return bytes(b)

def patch_frame2(path, frame_off, byte_index, value):
    """Set one byte of a frame header (0-based within the 26-byte body), fix that frame's CRC and the footer."""
    import vfa2 as V2
    b = bytearray(pathlib.Path(path).read_bytes())
    b[frame_off + byte_index] = value
    b[frame_off + V2.FRAME.size:frame_off + V2.FRAME_SIZE] = struct.pack("<I", V2.crc32(bytes(b[frame_off:frame_off + V2.FRAME.size])))
    pathlib.Path(path).write_bytes(refoot2(b))

def t2_roundtrip(work, corpus):
    for flags in ([], ["--solid"], ["--chunk-exp", "12"], ["--solid", "--chunk-exp", "12"]):
        tag = " ".join(flags) or "non-solid, 64 MiB chunks"
        arc = work / f"v2rt_{len(flags)}_{'s' if '--solid' in flags else 'n'}.vfa"
        r = vfa("c", arc, corpus.name, "--format", "vfa2", *flags, cwd=corpus.parent)
        if not check(f"vfa2 create ({tag})", r.returncode == 0, r.stderr[-300:]): continue
        check(f"vfa2 test   ({tag})", vfa("t", arc).returncode == 0)
        ok, why = extract_cmp(arc, corpus, work); check(f"vfa2 bytes  ({tag})", ok, why)
        if "12" in flags:
            with vx.open_container(str(arc)) as c:
                c.unlock(None)
                multi = max(len(e["extents"]) for e in c.entries if e["entry_type"] == vx.ET_FILE)
                check(f"vfa2 files span several 4 KiB chunks ({tag}): max {multi} extents, {len(c.chunks)} chunks", multi > 1)
    dup = build2(work / "v2dup.vfa", [("z/a", b"same bytes " * 900), ("z/b", b"same bytes " * 900), ("z/c", b"other")])
    with vx.open_container(str(dup)) as c:
        c.unlock(None); out = work / "v2dup_out"; shutil.rmtree(out, ignore_errors=True); c.extract(str(out))
        check("vfa2 dedup: two identical files share one chunk, both extract", len(c.chunks) == 2 and
              (out / "z/a").read_bytes() == (out / "z/b").read_bytes() == b"same bytes " * 900)
    with vx.open_container(str(build2(work / "v2emp.vfa", [], dirs=()))) as c:
        c.unlock(None); check("vfa2 empty archive (no chunks, no entries) is valid", c.entries == [] and c.chunks == [])

def t2_sample(work):
    if not (HERE / "sample").is_dir(): skip("vfa2 sample\\ round-trips", "sample folder not found"); return
    stage = work / "sample_copy2"; shutil.rmtree(stage, ignore_errors=True)
    shutil.copytree(HERE / "sample", stage / "sample", ignore=shutil.ignore_patterns("__pycache__"))
    for flags in ([], ["--solid"], ["--method", "stored"], ["--solid", "--filter", "bcj-x86"]):
        arc = work / f"v2sample_{len(flags)}.vfa"
        vfa("c", arc, "sample", "--format", "vfa2", *flags, cwd=stage)
        ok, why = extract_cmp(arc, stage / "sample", work)
        check(f"vfa2 sample\\ round-trip ({' '.join(flags) or 'non-solid'}; {arc.stat().st_size:,} bytes)", ok, why)

def t2_encrypt(work, corpus):
    env = {"VFA_TEST_PW": "correct horse ☃"}; kdf = ["--kdf-mem-kib", "8192", "--kdf-time", "1", "--kdf-parallel", "1"]
    for solid in (False, True):
        arc = work / f"v2enc_{solid}.vfa"
        vfa("c", arc, corpus.name, "--format", "vfa2", "--password-env", "VFA_TEST_PW", *kdf, *(["--solid"] if solid else []), cwd=corpus.parent, env=env)
        ok, why = extract_cmp(arc, corpus, work, "--password-env", "VFA_TEST_PW", env=env)
        check(f"vfa2 encrypted round-trip ({'solid' if solid else 'non-solid'})", ok, why)
        out = work / "v2wrongpw"; shutil.rmtree(out, ignore_errors=True)
        r = vfa("x", arc, "-o", out, "--password-env", "VFA_TEST_PW", env={"VFA_TEST_PW": "wrong"}, expect=None)
        check(f"vfa2 wrong password -> exit 5, nothing written ({'solid' if solid else 'non-solid'})",
              r.returncode == 5 and not any(p.is_file() for p in out.rglob("*")), f"exit {r.returncode}")
    check("vfa2 encrypted list without password refuses", vfa("l", work / "v2enc_True.vfa", expect=None).returncode != 0)
    # the encryption libraries load only when needed: importing argon2 alone costs ~0.17 s per run on Windows
    def loaded(*argv, env=None):
        e = dict(os.environ); e.update(env or {})
        r = subprocess.run([PY, "-X", "importtime", str(HERE / "vfa.py"), *map(str, argv)], capture_output=True, text=True, env=e)
        mods = {ln.split("|")[-1].strip() for ln in r.stderr.splitlines() if ln.startswith("import time:")}
        return r.returncode, {m.split(".")[0] for m in mods} & {"argon2", "cryptography"}
    plain = build2(work / "v2plain.vfa", [("z/a", b"plain " * 100)])
    out = work / "v2lazy"; shutil.rmtree(out, ignore_errors=True)
    rc, got = loaded("x", plain, "-o", out)
    check("vfa2: extracting an unencrypted archive loads neither argon2 nor cryptography", rc == 0 and not got, f"rc={rc} {got}")
    shutil.rmtree(out, ignore_errors=True)
    rc, got = loaded("x", work / "v2enc_True.vfa", "-o", out, "--password-env", "VFA_TEST_PW", env=env)
    check("vfa2: an encrypted archive still loads them on demand and extracts", rc == 0 and got == {"argon2", "cryptography"},
          f"rc={rc} {got}")
    # the cleartext frame header (coder/filter ids, sizes) is bound into AES-GCM as associated data:
    # decrypting with any header byte changed must fail
    arc = build2(work / "v2enc_aad.vfa", [("z/a", b"x" * 5000)], password=b"pw", kdf=(1, 1024, 1))
    with vx.open_container(str(arc)) as c:
        c.unlock("pw"); import vfa2 as V2
        fh = c._read_frame_header(c.chunks[0][0], V2.CHUNK_MAGIC, "chunk 0")
        results = []
        for i in range(V2.FRAME.size):
            t = dict(fh); h = bytearray(fh["hdr"]); h[i] ^= 1; t["hdr"] = bytes(h)
            try: c._frame_payload(t, c.data_key); results.append(False)
            except vx.VFAError as e: results.append("Decryption failed" in str(e))
        check(f"vfa2 every frame-header byte is authenticated by AES-GCM ({sum(results)}/{len(results)})", all(results))

def t2_random_access(work):
    big = work / "ra_src"
    if not big.exists():
        (big / "d").mkdir(parents=True); rnd = random.Random(7)
        for i in range(24):
            (big / f"d/f{i:02d}.bin").write_bytes(rnd.randbytes(4 * 1024 * 1024))
            if i == 12: (big / "d/f12_needle.bin").write_bytes(b"NEEDLE-" + rnd.randbytes(5000))
    needle = (big / "d/f12_needle.bin").read_bytes()
    for flags in ([], ["--solid"]):
        arc = work / f"v2ra_{len(flags)}.vfa"
        vfa("c", arc, big.name, "--format", "vfa2", "--chunk-exp", "22", *flags, cwd=big.parent)
        with vx.open_container(str(arc)) as c:
            c.unlock(None); seen = set(); orig = c.chunk_data
            c.chunk_data = lambda i: (seen.add(i), orig(i))[1]
            out = work / "v2ra_out"; shutil.rmtree(out, ignore_errors=True)
            t0 = time.perf_counter(); c.extract(str(out), members=["ra_src/d/f12_needle.bin"]); dt = time.perf_counter() - t0
            tag = "solid" if flags else "non-solid"
            check(f"vfa2 random access ({tag}): member byte-identical", (out / "ra_src/d/f12_needle.bin").read_bytes() == needle)
            check(f"vfa2 random access ({tag}): decoded {len(seen)} of {len(c.chunks)} chunks in {dt*1000:.0f} ms",
                  len(seen) <= 2 and len(c.chunks) >= 20, str(seen))

def t2_refuse(work):
    import vfa2 as V2
    f = [("z/a.txt", b"payload " * 100)]
    def refused(name, path, needle, verify=True):
        try:
            open_extract(path, work / "refuse2_out", verify=verify); return check(name, False, "was accepted")
        except vx.VFAError as e:
            return check(name, needle.lower() in str(e).lower(), f"message: {e}")
        except Exception as e:
            return check(name, False, f"crashed: {e!r}")
    def accepted(name, path):
        try:
            out = work / ("acc_" + path.stem); shutil.rmtree(out, ignore_errors=True); open_extract(path, out)
            check(name, (out / "z/a.txt").read_bytes() == f[0][1])
        except Exception as e: check(name, False, repr(e))
    refused("vfa2 refuse: min_reader_version 2", build2(work / "r_minr.vfa", f, min_reader=2), "reader of version 2")
    refused("vfa2 refuse: unknown required feature bit", build2(work / "r_feat.vfa", f, required_extra=1 << 7), "requires features")
    accepted("vfa2 accept: longer header (future optional fields)", build2(work / "r_hx.vfa", f, header_extra=b"\x01" * 22))
    p = build2(work / "r_flag.vfa", f)
    with vx.open_container(str(p)) as c: c.unlock(None); off = c.chunks[0][0]
    patch_frame2(p, off, 6, 0x80)
    refused("vfa2 refuse: unknown frame flag", p, "frame flags")
    # ids no reader implements (coder 2 was the example until M5 implemented it); the real entry, if any, is put back
    for table, cid, needle, label in ((V2.CODERS, 9, "coder id 9", "coder 9"), (V2.FILTERS, 5, "text", "filter 5")):
        # the test coder must shrink its input, or the writer (correctly) stores the chunk with coder 0 instead
        enc = (lambda raw, level=0: (b"", bytes(raw)[:8])) if table is V2.CODERS else (lambda raw, params=b"": (b"", bytes(raw)))
        prev = table.get(cid); table[cid] = V2.Codec(cid, "test-only", enc, None)
        try: p = build2(work / f"r_c{cid}.vfa", f, **({"coder": cid} if table is V2.CODERS else {"filt": cid}))
        finally:
            if prev is None: del table[cid]
            else: table[cid] = prev
        refused(f"vfa2 refuse: unimplemented {label} is named ({needle})", p, needle)
    # what an M1 build (stored only) does with an M3 archive: names the coder/filter it lacks, writes nothing
    p = build2(work / "r_m3.vfa", [("z/a.txt", b"payload " * 100), ("z/b.bin", bytes(range(256)) * 64)], coder=1, filt=(1, b"\x01"))
    saved = (V2.CODERS.pop(1), dict(V2.RESERVED_CODERS)); V2.RESERVED_CODERS[1] = "vulp-tans (M3)"
    try: refused("vfa2 refuse: a reader without vulp-tans names it (simulated M1 reader)", p, "coder id 1 (vulp-tans")
    finally: V2.CODERS[1] = saved[0]; V2.RESERVED_CODERS.clear(); V2.RESERVED_CODERS.update(saved[1])
    saved = V2.FILTERS.pop(1)
    try: refused("vfa2 refuse: a reader without the delta filter names it", p, "filter id 1")
    finally: V2.FILTERS[1] = saved
    refused("vfa2 refuse: unknown critical index record", build2(work / "r_crit.vfa", f, records=[(77, V2.XR_CRITICAL, b"x")]), "record type 77")
    accepted("vfa2 accept: unknown optional index record", build2(work / "r_opt.vfa", f, records=[(78, 0, b"future")]))
    refused("vfa2 refuse: unknown entry type 9", build2(work / "r_et.vfa", f, extra_entries=[(9, "z/odd")]), "entry type 9")
    refused("vfa2 refuse: trailing bytes in the index", build2(work / "r_trail.vfa", f, index_mut=lambda r: r + b"junk"), "trailing")
    p = build2(work / "r_v1.vfa", f)
    try: vx.Container(str(p)); check("VFA1 reader names a VFA2 file as a different format", False, "accepted")
    except vx.VFAError as e: check("VFA1 reader names a VFA2 file as a different format", "different vfa format" in str(e).lower(), str(e))

def t2_paths(work):
    bad = ["../evil.txt", "/abs_evil.txt", "C:/drive_evil.txt", "a/../../evil2.txt"]
    if os.name == "nt": bad += ["CON", "nested/aux.txt", "file.txt:ads", "what?.txt"]
    for p in bad:
        arc = build2(work / "bad2.vfa", [("fine.txt", b"x"), (p, b"evil")], dirs=())
        dest = work / "jail2" / "inner"; shutil.rmtree(work / "jail2", ignore_errors=True); dest.mkdir(parents=True)
        try:
            open_extract(arc, dest); check(f"vfa2 path refused: {p!r}", False, "was extracted")
        except vx.VFAError:
            outside = [q for q in (work / "jail2").rglob("*") if q.is_file()]
            check(f"vfa2 path refused before writing anything: {p!r}", not outside, str(outside))
        except Exception as e:
            check(f"vfa2 path refused: {p!r}", False, f"crashed: {e!r}")
    # one path needed both as a file and as a directory (found by the structure fuzz: a flipped entry type)
    for label, files, dirs in (("file 'z' next to 'z/a.txt'", [("z", b"x"), ("z/a.txt", b"y")], ()),
                               ("directory entry 'z/d' that is also a file", [("z/d", b"x")], ("z", "z/d"))):
        arc = build2(work / "conflict2.vfa", files, dirs=dirs)
        dest = work / "conflict2_out"; shutil.rmtree(dest, ignore_errors=True)
        try:
            open_extract(arc, dest); check(f"vfa2 refuse: {label}", False, "was extracted")
        except vx.VFAError as e:
            written = [q for q in dest.rglob("*")] if dest.exists() else []
            check(f"vfa2 refuse before writing anything: {label}", not written and "as a directory" in str(e), f"{written} {e}")
        except Exception as e:
            check(f"vfa2 refuse: {label}", False, f"crashed: {e!r}")
    # the same through a directory symlink already at the destination: dest/x -> y, archive has "x/a" and "y"
    # (both where the directory resolves to, file "y", and the path as written, file "x")
    # (and a third case where "x/a" is dropped as an alias of "y/a" but still needs "x" as a directory)
    for other in ("y", "x", "y/a+x") if os.name != "nt" else ():
        files = [("x/a", b"x"), ("y/a", b"z"), ("x", b"y")] if other == "y/a+x" else [("x/a", b"x"), (other, b"y")]
        arc = build2(work / "conflict2l.vfa", files, dirs=())
        dest = work / "conflict2l_out"; shutil.rmtree(dest, ignore_errors=True); (dest / "y").mkdir(parents=True)
        os.symlink("y", dest / "x")
        label = ("'x/a', 'y/a' (its alias) and file 'x'" if other == "y/a+x" else f"'x/a' and file {other!r}") + \
                " when dest/x already links to y"
        try:
            open_extract(arc, dest); check(f"vfa2 refuse: {label}", False, "was extracted")
        except vx.VFAError as e:
            check(f"vfa2 refuse before writing anything: {label}",
                  not list((dest / "y").iterdir()) and (dest / "x").is_symlink() and "as a directory" in str(e), str(e))
        except Exception as e:
            check(f"vfa2 refuse: {label}", False, f"crashed: {e!r}")

def t2_append(work, corpus):
    """`vfa a` on VFA2: old chunks stay byte for byte, replaced paths, reuse of unchanged data, and an original that
    survives every failure."""
    import vfa as V, vfa2 as V2
    extra = work / "v2extra"; shutil.rmtree(extra, ignore_errors=True); (extra / "more/sub").mkdir(parents=True); (extra / "more/void").mkdir()
    (extra / "more/a.txt").write_text("appended\n"); (extra / "more/b.bin").write_bytes(random.Random(5).randbytes(70_000))
    (extra / "more/sub/c.txt").write_text("text " * 50_000); (extra / "more/empty").write_bytes(b"")
    env = {"VFA_TEST_PW": "pw"}; pw = ["--password-env", "VFA_TEST_PW"]
    kdf = ["--kdf-mem-kib", "8192", "--kdf-time", "1", "--kdf-parallel", "1"]
    leftovers = lambda: [p.name for p in work.glob("*.tmp")]
    def entries(arc, password=None):
        with vx.open_container(str(arc)) as c:
            c.unlock(password); return {vx._norm(e["path"]): e for e in c.entries}, list(c.chunks), c.index_off, len(c.entries), c.routing()

    for solid in (False, True):
        for enc in (False, True):
            tag = f"{'solid' if solid else 'non-solid'}{' encrypted' if enc else ''}"
            arc = work / f"v2app_{solid}_{enc}.vfa"; pwf = pw if enc else []; sf = ["--solid"] if solid else []
            vfa("c", arc, corpus.name, "--format", "vfa2", *pwf, *kdf, *sf, cwd=corpus.parent, env=env)
            _, ch0, end0, n0, _ = entries(arc, "pw" if enc else None); before = arc.read_bytes()[:end0]
            r1 = vfa("a", arc, "more", *pwf, *sf, cwd=extra, env=env)
            stage = work / "v2extra2"; shutil.rmtree(stage, ignore_errors=True); (stage / "more").mkdir(parents=True)
            (stage / "more/a.txt").write_text("a newer version\n")
            r2 = vfa("a", arc, "more/a.txt", *pwf, *sf, cwd=stage, env=env)
            out = work / "v2app_out"; shutil.rmtree(out, ignore_errors=True)
            r = vfa("x", arc, "-o", out, *pwf, env=env)
            want = tree(extra / "more"); want["a.txt"] = hashlib.sha256((stage / "more/a.txt").read_bytes()).hexdigest()
            check(f"vfa2 append twice + full round-trip, replaced file is the new one ({tag})",
                  not (r1.returncode or r2.returncode or r.returncode) and same_tree(corpus, out / corpus.name)[0]
                  and tree(out / "more") == want and "duplicate" not in r.stderr, r1.stderr[-200:] + r2.stderr[-200:] + r.stderr[-200:])
            _, ch1, _, n1, routing = entries(arc, "pw" if enc else None)
            check(f"vfa2 append: existing header and chunks unchanged, one entry per path ({tag})",
                  arc.read_bytes()[:end0] == before and ch1[:len(ch0)] == ch0 and n1 == n0 + 7, f"{n0} -> {n1}")
            check(f"vfa2 append: ROUTING covers old and new chunks ({tag})", sorted(c["chunk"] for c in routing) == list(range(len(ch1))))
            check(f"vfa2 append: archive tests OK, no temporary file left ({tag})",
                  vfa("t", arc, *pwf, env=env).returncode == 0 and not leftovers(), str(leftovers()))
            if enc:
                data = arc.read_bytes()
                r = vfa("a", arc, "more", *pw, cwd=extra, env={"VFA_TEST_PW": "wrong"}, expect=None)
                check(f"vfa2 append with the wrong password: exit 5, archive untouched ({tag})", r.returncode == 5 and arc.read_bytes() == data)
                nonces = set()
                with vx.open_container(str(arc)) as c:
                    c.unlock("pw")
                    for off, *_ in c.chunks: nonces.add(c._read_frame_header(off, V2.CHUNK_MAGIC, "x")["nonce"])
                check(f"vfa2 append: every chunk nonce is distinct ({tag})", len(nonces) == len(ch1))

    # appending the same tree again stores no data: unchanged files are found by size + CRC32 and compared
    arc = work / "v2app_False_False.vfa"; _, ch0, _, n0, _ = entries(arc)
    r = vfa("a", arc, corpus.name, cwd=corpus.parent); _, ch1, _, n1, _ = entries(arc)
    ok, why = extract_cmp(arc, corpus, work)
    check("vfa2 append of unchanged files adds no chunk and no entry", r.returncode == 0 and ch1 == ch0 and n1 == n0 and ok, f"{len(ch0)}->{len(ch1)} {n0}->{n1} {why}")

    # mixed coders, and thread count does not change the bytes
    base = work / "v2app_mix.vfa"; vfa("c", base, "more", "--format", "vfa2", "--method", "stored", cwd=extra)
    got = []
    for t in ("1", "4"):
        q = work / f"v2app_mix{t}.vfa"; shutil.copyfile(base, q)
        for m in ("cm", "tans"):
            vfa("a", q, corpus.name + ("/data.csv" if m == "cm" else "/utf8.txt"), "--method", m, "--chunk-exp", "18", "--threads", t, cwd=corpus.parent)
        got.append(q.read_bytes())
    e, ch, _, _, _ = entries(q); out = work / "v2app_mix_out"; shutil.rmtree(out, ignore_errors=True); open_extract(q, out)
    check("vfa2 append: stored + vulp-cm + vulp-tans chunks in one archive round-trip", {0, 1, 2} <= {c[3] for c in ch}
          and all((out / corpus.name / f).read_bytes() == (corpus / f).read_bytes() for f in ("data.csv", "utf8.txt")) and same_tree(extra / "more", out / "more")[0])
    check("vfa2 append determinism: --threads 1 and 4 write identical archives", got[0] == got[1])

    # library level: a hardlink to a replaced file keeps the old content; a chunk with a coder this version lacks is carried over
    def link(w):
        w.add_link("z/l", True, meta=b'{"hardlink_to": "z/a", "k": 1}'); w.add_link("z/m", True, meta=b'{"hardlink_to": "z/b"}')
    p = work / "v2app_lib.vfa"
    V2.CODERS[99] = V2.Codec(99, "future", lambda raw, level=0: (b"", raw[:-1]), lambda *a: b"")
    try:
        with open(p, "wb") as f:
            w = V2.Writer2(f, coder=0); w.add_file("z/a", 0o644, 0, b"old a"); w.add_file("z/b", 0o644, 0, b"old b"); link(w)
            w.coder = 99; w.filt = (0, b""); w.add_file("z/future", 0o644, 0, b"from the future"); w.close()
    finally: del V2.CODERS[99]
    q = work / "v2app_lib2.vfa"
    with vx.open_container(str(p)) as c, open(q, "wb") as f:
        c.unlock(None); w = V2.Writer2(f, base=c); w.add_file("z/a", 0o644, 0, b"new a"); w.add_file("z/n", 0o644, 0, b"from the future"); w.close()
    with vx.open_container(str(q)) as c:
        c.unlock(None); e = {x["path"]: x for x in c.entries}; data = lambda k: b"".join(bytes(b) for b in c.iter_entry(e[k]))
        check("vfa2 append: a hardlink to a replaced file becomes a file with the old content",
              e["z/l"]["entry_type"] == vx.ET_FILE and data("z/l") == b"old a" and json.loads(e["z/l"]["meta"]) == {"k": 1}
              and data("z/a") == b"new a" and e["z/m"]["entry_type"] == vx.ET_HARDLINK)
        check("vfa2 append: a chunk with an unknown coder is carried over, still refused by name", c.chunks[2][3] == 99 and data("z/n") == b"from the future"
              and "coder id 99" in _err(lambda: data("z/future")))

    # refusals: non-zero exit, archive byte-identical, nothing left behind
    def refused(name, arc, *argv, cwd=extra, want="", env=None):
        data = pathlib.Path(arc).read_bytes(); r = vfa("a", arc, *argv, cwd=cwd, env=env, expect=None)
        check(f"vfa2 append refuses {name}", r.returncode != 0 and want in r.stderr and "Traceback" not in r.stderr
              and pathlib.Path(arc).read_bytes() == data and not leftovers(), f"exit {r.returncode} {r.stderr[-300:]}")
    b = bytearray(base.read_bytes()); b[V2.HEADER_SIZE + V2.FRAME_SIZE + 3] ^= 1; bad = work / "v2app_bad.vfa"; bad.write_bytes(b)
    refused("a corrupted archive", bad, "more", want="integrity check FAILED")
    sfx = work / "v2app_sfx.exe"; sfx.write_bytes(b"MZ" + bytes(5000) + base.read_bytes()); refused("an SFX", sfx, "more", want="plain .vfa")
    refused("a password on an unencrypted archive", base, "more", *pw, env=env, want="not encrypted")
    refused("a VFA1 method", base, "more", "--method", "zstd", want="VFA1 method")
    refused("a path outside the tree", base, "../v2extra/more", want="traversal")
    clash = work / "v2clash"; shutil.rmtree(clash, ignore_errors=True); clash.mkdir(); (clash / "more").write_text("file")
    refused("a file where the archive has a directory", base, "more", cwd=clash, want="both a file and a directory")
    # names that differ only in case are one path on some volumes: refuse exactly where extraction would
    for name, had, add in (("a directory", [("z/foo", b"x")], "FOO/a"), ("an empty directory", [("z/foo", b"x")], "FOO/"), ("a file", [("z/foo/a", b"x")], "FOO")):
        q = build2(work / "v2app_case.vfa", had); cased = work / "v2cased"; shutil.rmtree(cased, ignore_errors=True)
        t = cased / "z" / add; (t if add.endswith("/") else t.parent).mkdir(parents=True)
        if not add.endswith("/"): t.write_text("new")
        if vx._case_insensitive(str(work)): refused(f"{name} that differs only in case from an archived path of the other kind", q, "z", cwd=cased, want="both a file and a directory")
        else:
            r = vfa("a", q, "z", cwd=cased); out = work / "v2cased_out"; shutil.rmtree(out, ignore_errors=True); open_extract(q, out)
            check(f"vfa2 append: {name} that differs only in case is a different path here", r.returncode == 0 and (out / "z" / add).exists() and (out / had[0][0]).exists())
    q = build2(work / "v2app_oldclash.vfa", [("z/foo", b"x"), ("z/foo/a", b"y")])
    check("vfa2 append: a clash the archive already had does not block other additions", vfa("a", q, "more", cwd=extra).returncode == 0)
    refused("an unknown optional feature", _opt_bit(work / "v2app_opt.vfa"), "more", want="optional features 0x2")
    refused("unknown header fields", build2(work / "v2app_hdr.vfa", [("z/a", b"x")], header_extra=b"new!"), "more", want="header fields")
    refused("an unknown (non-critical) index record", build2(work / "v2app_rec.vfa", [("z/a", b"x")], records=[(77, 0, b"?")]), "more", want="index data")
    v1 = work / "v1app_opts.vfa"; vfa("c", v1, "more", cwd=extra)
    refused("VFA2 options on a VFA1 archive", v1, "more", "--solid", want="--solid"); refused("a VFA2 coder on a VFA1 archive", v1, "more", "--method", "cm", want="VFA2 coder")

    # failures half-way: an exception while adding, a process that dies before the end, a replace that is denied
    data = base.read_bytes()
    run = lambda patch: subprocess.run([PY, "-c", "import os, sys; sys.path.insert(0, sys.argv[1]); import vfa, vfa2\n" + patch
                                        + "\nvfa.main(['a', sys.argv[2], 'more'])", str(HERE), str(base)], capture_output=True, text=True, cwd=extra)
    r = run("def boom(*a, **k): raise OSError(28, 'No space left on device')\nvfa2.Writer2.close = boom")
    check("vfa2 append: a write error leaves the archive as it was and no temporary file", r.returncode != 0 and "No space" in r.stderr and base.read_bytes() == data and not leftovers())
    r = run("def boom(*a): raise PermissionError(13, 'in use')\nos.replace = boom")
    check("vfa2 append: a denied replace leaves the archive as it was and no temporary file", r.returncode != 0 and "Cannot replace" in r.stderr and base.read_bytes() == data and not leftovers(), r.stderr[-300:])
    r = run("orig = vfa2.Writer2.close\ndef touch(w, *a):\n    orig(w, *a); os.utime(sys.argv[2], (1, 1))\nvfa2.Writer2.close = touch")
    check("vfa2 append: an archive changed meanwhile is not overwritten", r.returncode != 0 and "changed by another program" in r.stderr and base.read_bytes() == data and not leftovers(), r.stderr[-300:])
    r = run("vfa2.Writer2.close = lambda *a: os._exit(9)")
    check("vfa2 append: a process killed half-way leaves the archive as it was", r.returncode == 9 and base.read_bytes() == data and vfa("t", base).returncode == 0)
    for p in work.glob("*.tmp"): p.unlink()

def t2_checkpoint(work, corpus):
    """`vfa c --checkpoint`: a pack that is killed goes on where it was; nothing that changed in between goes in old."""
    import vfa2 as V2
    top = work / "v2cp"; shutil.rmtree(top, ignore_errors=True); src = top / "src"; src.mkdir(parents=True)
    shutil.copytree(corpus, src / "c", ignore=shutil.ignore_patterns("program.exe", "random.bin", "repetitive.txt")); rnd = random.Random(8)
    (src / "c/noise.bin").write_bytes(rnd.randbytes(700_000))
    for n in ("same1", "same2"): (src / "c" / n).write_bytes(b"the same twice " * 9000)
    arc = top / "a.vfa"; env = {"VFA_TEST_PW": "pw"}; pw = ["--password-env", "VFA_TEST_PW", "--kdf-mem-kib", "8192", "--kdf-time", "1", "--kdf-parallel", "1"]
    left = lambda: sorted(p.name for p in top.glob("a.vfa.*"))
    def pack(*opts, die=None, patch="", e=env, cwd=src, args=("c",), out=None):
        """die: kill the process after that many chunks were saved; a negative number: in the middle of writing that chunk."""
        code = "import os, sys; sys.path.insert(0, sys.argv[1]); import vfa, vfa2\nW = vfa2.CheckpointWriter; n = [0]\n" + patch
        if die is not None and die >= 0:
            code += f"\nreal = W._record\ndef rec(w, d):\n    real(w, d); n[0] += 'raw' in d\n    if n[0] >= {die}: os._exit(9)\nW._record = rec"
        elif die is not None:
            code += f"\nreal = W._write_encoded\ndef enc(w, *a):\n    n[0] += 1\n    if n[0] >= {-die}: w.store.write(b'VCK2 half a chunk'); w.store.flush(); os._exit(9)\n    real(w, *a)\nW._write_encoded = enc"
        return subprocess.run([PY, "-c", code + "\nvfa.main(sys.argv[2:])", str(HERE), "c", str(out or arc), *args, "--format", "vfa2", *opts], capture_output=True, text=True,
                              cwd=cwd, env={**os.environ, **e})
    cp = lambda *o, **k: pack("--checkpoint", *o, **k)
    def good(password=None, want=src):
        out = top / "out"; shutil.rmtree(out, ignore_errors=True); open_extract(arc, out, password); return same_tree(want, out)[0]
    def clean():
        for p in top.glob("a.vfa*"): p.unlink()
    small = ["--chunk-exp", "17"]
    for opts in (small, [*small, "--solid"], [*small, "--no-dedup", "--threads", "1"], [*small, "--method", "cm", "--level", "1"]):
        tag = " ".join(opts[2:]) or "default"; clean()
        pack(*opts, out=top / "plain.bin"); want = (top / "plain.bin").read_bytes()
        r = cp(*opts); ok = r.returncode == 0 and arc.read_bytes() == want and not left(); arc.write_bytes(b"old")
        codes = [cp(*opts, die=d).returncode for d in (0, 1, -3, 7, -2, 5)]; old = arc.read_bytes() == b"old"; r = cp(*opts)
        check(f"vfa2 checkpoint: stopped six times, then identical to an archive made in one go ({tag})",
              ok and codes == [9] * 6 and old and r.returncode == 0 and "Continuing" in r.stdout and arc.read_bytes() == want and not left() and good(), f"{ok} {codes} {old} {r.stdout[-200:]}{r.stderr[-300:]}")
    def made(r):
        m = re.search(r"(\d+) chunk\(s\)\. Solid=\w+(?:\. (\d+) chunk)?", r.stdout); return (int(m[1]), int(m[2] or 0)) if m else (0, 0)

    # encrypted: same keys, no nonce twice, equal files do not show, the log tells nothing
    clean(); r0 = cp(*small, *pw, die=30); log = (top / ("a.vfa" + V2.CP_LOG)).read_bytes(); store = (top / ("a.vfa" + V2.CP_STORE)).read_bytes()
    r = cp(*small, e=env, die=None); check("vfa2 checkpoint refuses to go on without the password", r.returncode != 0 and "with a password" in r.stderr, r.stderr[-300:])
    r = cp(*small, *pw, e={"VFA_TEST_PW": "no"}); check("vfa2 checkpoint refuses a wrong password (exit 5)", r.returncode == 5 and "Wrong password" in r.stderr, r.stderr[-300:])
    check("vfa2 checkpoint: refusals leave the checkpoint as it was", (top / ("a.vfa" + V2.CP_LOG)).read_bytes() == log and (top / ("a.vfa" + V2.CP_STORE)).read_bytes() == store)
    check("vfa2 checkpoint: the log of an encrypted archive is encrypted", b"raw" not in log and b"coder" not in log and b"chunk" not in log)
    cp(*small, *pw, die=5); r = cp(*small, *pw); nonces = []; datas = []
    with vx.open_container(str(arc)) as c:
        c.unlock("pw")
        for off, *_ in c.chunks: fh = c._read_frame_header(off, V2.CHUNK_MAGIC, "x"); nonces.append(fh["nonce"]); datas.append(bytes(c.arc[fh["body"]:fh["end"]]))
    check("vfa2 checkpoint: encrypted, went on with the saved chunks, every nonce and every chunk distinct",
          r0.returncode == 9 and r.returncode == 0 and made(r)[1] >= 35 and good("pw") and len(set(nonces)) == len(nonces) and len(set(datas)) == len(datas) and not left(), f"{made(r)} {r.stderr[-300:]}")
    clean(); cp(*small, die=5); r = cp(*small, *pw)
    check("vfa2 checkpoint refuses to add a password half-way", r.returncode != 0 and "without a password" in r.stderr, r.stderr[-300:])
    r = cp(*small, "--level", "7", "--solid"); check("vfa2 checkpoint refuses other options by name", r.returncode != 0 and "--level, --solid" in r.stderr and "Traceback" not in r.stderr, r.stderr[-300:])

    # files that change while nobody looks, with size and time as before: never the old content
    for enc in (False, True):
        for opts in ([], ["--solid"]):
            o = [*small, *opts, *(pw if enc else [])]; clean(); s2 = top / "s2"; shutil.rmtree(s2, ignore_errors=True); shutil.copytree(src, s2)
            cp(*o, die=25, cwd=s2); f = s2 / "c/allbytes.bin"; st = f.stat(); b = bytearray(f.read_bytes()); b[1000] ^= 1; f.write_bytes(b); os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns))
            (s2 / "c/data.csv").write_bytes((s2 / "c/data.csv").read_bytes()[:-70_000] + b"shorter"); (s2 / "c/block_exact.bin").unlink(); (s2 / "c/aaa.bin").write_bytes(rnd.randbytes(200_000))
            full = pack("--checkpoint", *o, cwd=s2, patch="import shutil, types\nvfa2.shutil = types.SimpleNamespace(disk_usage=lambda p: types.SimpleNamespace(free=5), copymode=shutil.copymode)")
            r = cp(*o, cwd=s2); n, again = made(r)
            check(f"vfa2 checkpoint: changed, shortened, removed and added files are packed as they are now ({' '.join(opts) or 'non-solid'}{' encrypted' if enc else ''})",
                  r.returncode == 0 and good("pw" if enc else None, s2) and 0 < again and not left(), f"{n} {again} {r.stderr[-300:]}")
            check("vfa2 checkpoint: too little space to copy the saved chunks is said, and nothing is lost", full.returncode != 0 and "Not enough free space" in full.stderr and again == n, f"{n} {again} {full.stderr[-300:]}")

    # a damaged checkpoint: bad chunks are made again, a torn or damaged log only loses what follows
    want = pack(*small, out=top / "plain.bin") and (top / "plain.bin").read_bytes(); ps = top / ("a.vfa" + V2.CP_STORE); pl = top / ("a.vfa" + V2.CP_LOG)
    clean(); cp(*small, die=20); b0, l0 = ps.read_bytes(), pl.read_bytes(); res = []
    for name, b, l in (("byte", b0[:5000] + bytes([b0[5000] ^ 1]) + b0[5001:], l0), ("cut", b0[:len(b0) // 2], l0), ("zeros", b0[:len(b0) // 2] + bytes(len(b0) - len(b0) // 2), l0), ("empty store", b"", l0),
                       ("log cut", b0, l0[:-7]), ("log byte", b0, l0[:len(l0) // 2] + bytes([l0[len(l0) // 2] ^ 1]) + l0[len(l0) // 2 + 1:]), ("log zeros", b0, l0[:-300] + bytes(300)), ("only a header", b0[:V2.HEADER_SIZE], b""),
                       ("log start", b0, l0[:20]), ("tail", b0 + b"junk" * 99, l0 + b"junk")):
        ps.write_bytes(b); pl.write_bytes(l); r = cp(*small); res.append((name, r.returncode == 0 and good() and not left() and (arc.read_bytes() == want or name in ("byte", "zeros")), made(r)[1]))
    check("vfa2 checkpoint: damaged or torn checkpoints still give a correct archive", all(x[1] for x in res), str(res))
    clean(); ps.write_bytes(b"somebody's file"); r = cp(*small)
    check("vfa2 checkpoint does not touch a file of that name that is not its own", r.returncode != 0 and "not a VFA checkpoint" in r.stderr and ps.read_bytes() == b"somebody's file", r.stderr[-300:])
    # the same for the copy made at the end, and for an archive that happens to have the checkpoint's name; one's own copy goes
    pn = top / ("a.vfa" + V2.CP_NEW); got = []
    for p, data, before in ((pn, b"somebody's file", False), (pn, b"somebody's file", True), (pn, want, False), (ps, want, False)):
        clean()
        if before: cp(*small, die=3)
        p.write_bytes(data); r = cp(*small); got.append(r.returncode != 0 and "move it away" in r.stderr and p.read_bytes() == data and not arc.exists())
    dying = "W._copy_ = W._copy\ndef copy(w, *a):\n    w._copy_(*a); w.f.flush(); os._exit(9)\nW._copy = copy"
    clean(); r = pack("--checkpoint", *small, "--recovery", "5", patch=dying); got.append(r.returncode == 9 and pn.exists())
    r = cp(*small, "--level", "7"); got.append(r.returncode != 0 and pn.exists())
    r = cp(*small); got.append(r.returncode == 0 and arc.read_bytes() == want and not left())
    check("vfa2 checkpoint deletes an unfinished copy of its own, and nobody else's file", all(got), str(got))
    clean(); cp(*small, die=3); w = V2.CheckpointWriter(str(arc), chunk_size=1 << 17, coder=3, filt=None, level=5, cdc=True); r = cp(*small); w.release()
    check("vfa2 checkpoint: two processes cannot work on one archive", r.returncode != 0 and "Another process" in r.stderr, r.stderr[-300:])
    # recovery data goes in front of the archive: killed at any moment of that, all chunks are still there
    clean(); pack(*small, "--recovery", "10", out=top / "plain.bin"); rec = (top / "plain.bin").read_bytes(); got = []
    for at in ("def boom(*a): os._exit(9)\nR._shift = boom", "def boom(f, *a): f.seek(0); f.write(b'VFR1' * 999); f.flush(); os._exit(9)\nR._write_packets = boom",
               "def boom(*a): os._exit(9)\nW.commit = boom"):
        r = pack("--checkpoint", *small, "--recovery", "10", patch="import vfa2_recovery as R\n" + at); got.append((r.returncode, pn.exists()))
    r = cp(*small, "--recovery", "10"); n, again = made(r)
    check("vfa2 checkpoint with --recovery: same file as in one go, and a kill while adding it loses nothing",
          got == [(9, True)] * 3 and r.returncode == 0 and arc.read_bytes() == rec and n == again > 0 and not left() and vfa("t", arc).returncode == 0, f"{got} {n} {again} {r.stderr[-300:]}")
    r = cp(*small, die=5); r = cp(*small, "--recovery", "10"); check("vfa2 checkpoint: --recovery may be added when going on", r.returncode == 0 and arc.read_bytes() == rec and made(r)[1] >= 5)
    if os.name != "nt":                                     # the parts are private, the archive gets the mode it would have had anyway
        mode = lambda p: p.stat().st_mode & 0o777; got = []; mask = os.umask(0o022)
        try:
            for old, rec in ((None, []), (0o600, []), (0o640, ["--recovery", "5"])):
                clean()
                if old: arc.write_bytes(b"old"); arc.chmod(old)
                r = pack("--checkpoint", *small, *rec, patch=dying) if rec else cp(*small, die=3)
                got.append(([mode(p) for p in top.glob("a.vfa.*")], cp(*small, *rec).returncode, mode(arc) == (old or 0o644)))
        finally: os.umask(mask)
        check("vfa2 checkpoint: the saved parts are readable by their owner only, the finished archive as usual",
              [len(g[0]) for g in got] == [2, 2, 3] and all(set(g[0]) == {0o600} and g[1:] == (0, True) for g in got), str(got))
    # a second process that starts just as the first one deletes its log: it is refused, or keeps its own log
    clean(); kw = dict(chunk_size=1 << 17, coder=3, filt=None, level=5); w = V2.CheckpointWriter(str(arc), **kw); w.add_file("x", 0o644, 0, b"1"); w.close(); real = os.remove; second = []
    def remove(p, *a, **k):
        if str(p).endswith(V2.CP_LOG) and not second:
            try: second.append(V2.CheckpointWriter(str(arc), **kw))
            except vx.VFAError as e: second.append(str(e))
        return real(p, *a, **k)
    os.remove = remove
    try: w.commit()
    finally: os.remove = real
    check("vfa2 checkpoint: finishing never deletes the log of a process that starts at that moment",
          len(second) == 1 and ("Another process" in second[0] if isinstance(second[0], str) else pl.exists()), str(second))
    if second and not isinstance(second[0], str): second[0].release()
    clean(); r = pack("--checkpoint", *small, patch="W.commit = lambda w: (_ for _ in ()).throw(PermissionError(13, 'in use'))"); r2 = cp(*small)
    check("vfa2 checkpoint: an output that cannot be replaced loses no work", "Cannot replace" in r.stderr and r2.returncode == 0 and len(set(made(r2))) == 1 and arc.read_bytes() == want, r.stderr[-300:])
    # Windows replaces, opens for writing and deletes no read-only file; elsewhere that is imitated
    imitate = "" if os.name == "nt" else """import types
def deny(path):
    if os.path.exists(path) and not os.stat(path).st_mode & 0o200: vfa.WIN = True; raise PermissionError(13, 'Access is denied', path)
def first(f, n): return lambda *a, **k: (deny(a[n]), f(*a, **k))[1]
vfa2.os = types.SimpleNamespace(**{**vars(os), 'name': 'nt', 'open': first(os.open, 0), 'replace': first(os.replace, 1), 'remove': first(os.remove, 0)})
vfa2._lock_file = lambda f: True
"""
    for opts in (small, [*small, "--recovery", "10"]):
        clean(); pack(*opts, out=top / "plain.bin"); arc.write_bytes(b"old"); arc.chmod(0o444)
        r = pack("--checkpoint", *opts, patch=imitate); old = arc.read_bytes() == b"old"; kept = left(); arc.chmod(0o644)
        r2 = pack("--checkpoint", *opts, patch=imitate)
        check(f"vfa2 checkpoint: a read-only output on Windows is named as such and loses no work{' (--recovery)' if '--recovery' in opts else ''}",
              r.returncode != 0 and "read-only" in r.stderr and "another program" not in r.stderr and old and len(kept) == 2 and r2.returncode == 0
              and len(set(made(r2))) == 1 and arc.read_bytes() == (top / "plain.bin").read_bytes() and not left(), f"{kept} {r.stderr[-300:]} {r2.stderr[-300:]}")
    clean(); r = pack("--checkpoint", *small, patch="n2 = [0]\nreal2 = W._chunk\ndef stop(w, *a):\n    n2[0] += 1\n    if n2[0] > 9: raise KeyboardInterrupt\n    return real2(w, *a)\nW._chunk = stop")
    check("vfa2 checkpoint: Ctrl-C says how to go on", r.returncode == 130 and "same command again" in r.stderr and "Traceback" not in r.stderr and len(left()) == 2 and cp(*small).returncode == 0 and arc.read_bytes() == want, r.stderr[-300:])
    # the archive inside the folder being packed: its own files stay out
    inside = src / "c/in.vfa"
    try:
        cp(*small, die=5, out=inside); r = cp(*small, out=inside); r = cp(*small, out=inside)
        with vx.open_container(str(inside)) as c: c.unlock(None); names = [e["path"] for e in c.entries]
        check("vfa2 checkpoint: an archive inside the packed folder does not pack itself", r.returncode == 0 and not any("in.vfa" in x for x in names))
    finally:
        for p in (src / "c").glob("in.vfa*"): p.unlink()
    r = vfa("c", top / "v1.vfa", "c", "--checkpoint", cwd=src, expect=None); check("vfa1 refuses --checkpoint by name", r.returncode != 0 and "--format vfa2 only" in r.stderr)
    # models (chunks with a coder of their own)
    m = top / "m"; m.mkdir(); (m / "a.obj").write_bytes(obj_text(40)); (m / "b.txt").write_text("text " * 90_000); (m / "c.obj").write_bytes(obj_text(30, seed=2)); o = ["--obj", "on", "--solid", "--chunk-exp", "20"]
    pack(*o, cwd=top, args=("m",), out=top / "plain.bin"); clean(); cp(*o, cwd=top, args=("m",), die=1); cp(*o, cwd=top, args=("m",), die=1); r = cp(*o, cwd=top, args=("m",))
    check("vfa2 checkpoint: models, solid", r.returncode == 0 and made(r)[1] >= 2 and arc.read_bytes() == (top / "plain.bin").read_bytes(), f"{made(r)} {r.stderr[-300:]}")

def _err(fn) -> str:
    try: fn(); return ""
    except vx.VFAError as e: return str(e)

def _opt_bit(path):
    """An archive whose header sets optional feature bit 1, with every checksum valid."""
    import vfa2 as V2
    b = bytearray(build2(path, [("z/a", b"x")]).read_bytes()); struct.pack_into("<I", b, 14, 2)
    struct.pack_into("<I", b, V2.HDR.size, V2.crc32(bytes(b[:V2.HDR.size]))); path.write_bytes(refoot2(b))
    return path

def t2_determinism(work, corpus):
    for flags in ([], ["--solid", "--chunk-exp", "16"]):
        a1, a2 = work / "d2a.vfa", work / "d2b.vfa"
        vfa("c", a1, corpus.name, "--format", "vfa2", *flags, cwd=corpus.parent); vfa("c", a2, corpus.name, "--format", "vfa2", *flags, cwd=corpus.parent)
        check(f"vfa2 determinism: same input -> identical archive ({' '.join(flags) or 'non-solid'})", a1.read_bytes() == a2.read_bytes())
    # parallel chunk encoding must not change a byte, and parallel decoding must restore the same tree
    for flags in ([], ["--solid"], ["--solid", "--method", "cm"]):
        a1, a4 = work / "d2t1.vfa", work / "d2t4.vfa"
        for arc, t in ((a1, "1"), (a4, "4")):
            vfa("c", arc, corpus.name, "--format", "vfa2", "--chunk-exp", "14", "--threads", t, *flags, cwd=corpus.parent)
        label = ' '.join(flags) or 'non-solid'
        check(f"vfa2 determinism: --threads 1 and 4 write identical archives ({label})", a1.read_bytes() == a4.read_bytes())
        ok, why = extract_cmp(a4, corpus, work, "--threads", "4")
        check(f"vfa2 --threads 4: round-trip ({label})", ok, why)
    # workers=0 (the default) runs only as many decoders as fit in vx.AUTO_DECODE_BUDGET; an explicit count is used
    import concurrent.futures as cf, vfa2 as V2
    arc = work / "d2t4.vfa"; real_budget, real_pool = vx.AUTO_DECODE_BUDGET, cf.ThreadPoolExecutor; pools = []
    class Pool(real_pool):
        def __init__(self, max_workers=None, *a, **k): pools.append(max_workers); super().__init__(max_workers, *a, **k)
    def used(budget, workers):
        vx.AUTO_DECODE_BUDGET = budget; pools.clear(); V2.ThreadPoolExecutor = Pool
        try:
            with V2.Archive2(str(arc)) as a: a.unlock(); a.extract(str(work / "d2budget"), workers=workers)
        finally: vx.AUTO_DECODE_BUDGET = real_budget; V2.ThreadPoolExecutor = real_pool; shutil.rmtree(work / "d2budget", ignore_errors=True)
        return pools[:]
    check("vfa2 extract: the automatic decoder count stays inside the memory budget",
          used(1 << 20, 0) == [] and len(used(1 << 40, 0)) == (1 if (os.cpu_count() or 1) > 1 else 0) and used(1 << 20, 3) == [3],
          f"{used(1 << 20, 0)} {used(1 << 40, 0)} {used(1 << 20, 3)}")
    # the archive must not depend on the order the filesystem lists directory entries in (NTFS sorts, ext4 does not)
    import vfa as V
    real_walk = os.walk
    def listing(walk):
        os.walk = walk
        try: return [(str(p), et) for p, _st, et in V.iter_tree([str(corpus)])]
        finally: os.walk = real_walk
    def reversed_walk(top, *a, **k):
        for r, d, f in real_walk(top, *a, **k):
            d.reverse(); f.reverse(); yield r, d, f
    check("vfa2 determinism: file order does not depend on directory listing order",
          listing(real_walk) == listing(reversed_walk))
    # the -O0/-O3 and cross-compiler check is the 'native' group (t2_native)

def t2_sfx(work, corpus):
    arc = work / "v2sfx.vfa"; vfa("c", arc, corpus.name, "--format", "vfa2", "--solid", cwd=corpus.parent)
    exe = work / "v2fake_sfx.exe"; exe.write_bytes(b"MZ" + os.urandom(5000) + arc.read_bytes())
    out = work / "v2sfx_out"; shutil.rmtree(out, ignore_errors=True)
    r = subprocess.run([PY, str(HERE / "sfx_stub.py"), "--from-file", str(exe), "-o", str(out)], capture_output=True, text=True)
    check("vfa2 SFX stub extracts stub+archive", r.returncode == 0 and same_tree(corpus, out / corpus.name)[0], r.stderr[-300:])
    sfi = work / "v2sfi.exe"
    r = subprocess.run([PY, str(HERE / "pack_sfi.py"), "--stub", str(exe), "--archive", str(arc), "--name", "T", "-o", str(sfi)], capture_output=True, text=True)
    with vx.open_container(str(sfi)) as c:
        c.unlock(None)
        check("vfa2 SFI container: pack_sfi accepts VFA2, manifest found, archive reads",
              r.returncode == 0 and (c.manifest or {}).get("name") == "T" and c.verify_digest() is True, r.stderr[-300:])
    # a PyInstaller stub finds its own data by searching backwards for its cookie; a payload holding a PyInstaller
    # program has that cookie inside it, so pack_sfi appends a re-based copy of the stub's cookie after the archive
    import pack_sfi as PS
    pkg = os.urandom(3000); cookie = struct.pack("!8sIIII64s", PS.PYI_MAGIC, len(pkg) + 88, 100, 50, 313, b"libpython3.13.so")
    pstub = work / "v2pyi_stub.exe"; pstub.write_bytes(b"MZ" + os.urandom(2000) + pkg + cookie + os.urandom(300))
    stub_pkg_start = 2 + 2000
    src = work / "v2pyi_src" / "app"; shutil.rmtree(src.parent, ignore_errors=True); src.mkdir(parents=True)
    (src / "inner.exe").write_bytes(os.urandom(4000) + PS.PYI_MAGIC + os.urandom(80) + os.urandom(4000))
    parc = work / "v2pyi.vfa"; vfa("c", parc, "app", "--format", "vfa2", "--method", "stored", cwd=src.parent)
    for mode in ("sfi", "sfx"):
        outf = work / f"v2pyi_{mode}.exe"
        r = subprocess.run([PY, str(HERE / "pack_sfi.py"), "--stub", str(pstub), "--archive", str(parc), "-o", str(outf),
                            *(["--sfx"] if mode == "sfx" else ["--name", "T"])], capture_output=True, text=True)
        data = outf.read_bytes(); last = data.rfind(PS.PYI_MAGIC)
        (plen,) = struct.unpack(">I", data[last + 8:last + 12])
        ok_trailer = r.returncode == 0 and last == len(data) - 88 and last + 88 - plen == stub_pkg_start
        ex = work / f"v2pyi_{mode}_out"; shutil.rmtree(ex, ignore_errors=True)
        r2 = subprocess.run([PY, str(HERE / "sfx_stub.py"), "--from-file", str(outf), "-o", str(ex)], capture_output=True, text=True)
        check(f"{mode.upper()} with a PyInstaller program in the payload: the stub's cookie comes last and points at its "
              f"own data, and the archive still extracts", ok_trailer and r2.returncode == 0
              and (ex / "app/inner.exe").read_bytes() == (src / "inner.exe").read_bytes(), f"{r.stderr[-200:]} {r2.stderr[-300:]}")
    # no PyInstaller program in the payload -> no trailer: stub + archive, byte for byte (as copy /b gives)
    plain = work / "v2pyi_plain.exe"
    r = subprocess.run([PY, str(HERE / "pack_sfi.py"), "--sfx", "--stub", str(pstub), "--archive", str(arc), "-o", str(plain)],
                       capture_output=True, text=True)
    check("SFX without a PyInstaller program in the payload: no trailer (stub + archive, as copy /b)",
          r.returncode == 0 and plain.read_bytes() == pstub.read_bytes() + arc.read_bytes(), r.stderr[-200:])
    # a trailer whose 32-bit length cannot reach the stub's data is refused, not written truncated
    try: PS.pyi_trailer(pstub.read_bytes(), 5 << 30); refused = False
    except ValueError: refused = True
    check("pack_sfi refuses a PyInstaller trailer past 4 GiB (its length field is 32-bit)", refused)
    b = bytearray(exe.read_bytes()); b[len(b) // 2] ^= 0x10; exe.write_bytes(bytes(b))
    out2 = work / "v2sfx_out2"; shutil.rmtree(out2, ignore_errors=True)
    r = subprocess.run([PY, str(HERE / "sfx_stub.py"), "--from-file", str(exe), "-o", str(out2)], capture_output=True, text=True)
    check("vfa2 SFX stub refuses a corrupted file and writes nothing", r.returncode != 0 and (not out2.exists() or not any(out2.rglob("*"))))

def t_signed(work, corpus, fmt):
    """Authenticode layout: [PE stub][archive][pad to 8][WIN_CERTIFICATE], PE security directory -> certificate.
    (A structural simulation: no real signtool run; the PE checksum is not updated.)"""
    arc = work / f"sig_{fmt}.vfa"; vfa("c", arc, corpus.name, "--format", fmt, cwd=corpus.parent)
    pe = bytearray(pathlib.Path(sys._base_executable if hasattr(sys, "_base_executable") else sys.executable).read_bytes())
    if pe[:2] != b"MZ":                             # not Windows: the interpreter is ELF/Mach-O -> a minimal PE32+ stub
        pe = bytearray(0x40); pe[0:2] = b"MZ"; pe[0x3C:0x40] = struct.pack("<I", 0x40)
        opt_hdr = bytearray(240); opt_hdr[0:2] = struct.pack("<H", 0x20B); opt_hdr[108:112] = struct.pack("<I", 16)
        pe += b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 0, 0, 0, 0, len(opt_hdr), 0x22) + opt_hdr
        pe += bytes(1024 - len(pe))
    e_lfanew, = struct.unpack("<I", pe[0x3C:0x40]); opt = e_lfanew + 24
    dd = opt + (96 if struct.unpack("<H", pe[opt:opt + 2])[0] == 0x10B else 112)
    so, sl = struct.unpack("<II", pe[dd + 32:dd + 40])
    if (so, sl) != (0, 0):                          # the interpreter is signed itself: strip that signature first
        if so + sl != len(pe): skip(f"{fmt} Authenticode layout", "cannot strip the test PE's own signature"); return
        pe = pe[:so]; pe[dd + 32:dd + 40] = bytes(8)
    import pack_sfi as PS
    for trailer in (b"", struct.pack("!8sIIII64s", PS.PYI_MAGIC, 1, 2, 3, 4, b"lib")):   # + pack_sfi's cookie copy
        body = bytes(pe) + arc.read_bytes() + trailer
        pad = (-len(body)) % 8; blob = os.urandom(1500)
        cert = struct.pack("<IHH", 8 + len(blob), 0x0200, 2) + blob
        pe[dd + 32:dd + 40] = struct.pack("<II", len(body) + pad, len(cert))
        signed = work / f"signed_{fmt}.exe"; signed.write_bytes(bytes(pe) + arc.read_bytes() + trailer + b"\0" * pad + cert)
        out = work / f"signed_out_{fmt}"; shutil.rmtree(out, ignore_errors=True)
        r = subprocess.run([PY, str(HERE / "sfx_stub.py"), "--from-file", str(signed), "-o", str(out)], capture_output=True, text=True)
        check(f"{fmt}: archive found and verified behind an Authenticode certificate table (pad {pad})"
              + (", with pack_sfi's PyInstaller cookie copy before it" if trailer else ""),
              r.returncode == 0 and same_tree(corpus, out / corpus.name)[0], r.stderr[-300:])

def t2_fuzz(work, n_cases, quick):
    rnd = random.Random(20261012)
    files = [("z/a.txt", b"alpha " * 300), ("z/b.bin", bytes(range(256)) * 9), ("z/empty", b""), ("z/c.txt", b"gamma\n" * 50)]
    # tANS targets add a big filterable file, so the solid chunk is split into segments with different filters
    tfiles = files + [("z/ramp.bin", bytes((i * 7) & 0xFF for i in range(300_000)))]
    twant = {p: hashlib.sha256(d).hexdigest() for p, d in tfiles}
    want = {p: hashlib.sha256(d).hexdigest() for p, d in files}
    targets = [
        ("vfa2 non-solid", build2(work / "fz2_n.vfa", files), None, (True, False)),
        ("vfa2 solid, 4 KiB chunks", build2(work / "fz2_s.vfa", files, solid=True, chunk_size=4096), None, (True, False)),
        ("vfa2 encrypted", build2(work / "fz2_e.vfa", files, password=b"pw", kdf=(1, 1024, 1)), "pw", (True, False)),
    ]
    run_fuzz(targets, want, n_cases, quick, rnd)
    import vfa2 as V2
    seg = build2(work / "fz2_g.vfa", tfiles, coder=1, filt=None, solid=True)
    with vx.open_container(str(seg)) as c:
        c.unlock(None)
        check("fuzz target really uses the segmented filter + tANS", any(ch[3] == 1 and ch[4] == V2.SEGMENTED for ch in c.chunks), str(c.chunks))
    run_fuzz([("vfa2 tANS + auto filter", build2(work / "fz2_t.vfa", tfiles, coder=1, filt=None), None, (True, False)),
              ("vfa2 tANS, solid, segmented filter", seg, None, (True, False)),
              ("vfa2 tANS + bitshuffle:4", build2(work / "fz2_b.vfa", tfiles, coder=1, filt=(2, b"\x04\x01")), None, (True, False)),
              ("vfa2 vulp-lz + auto filter", build2(work / "fz2_l.vfa", tfiles, coder=3, filt=None), None, (True, False))],
             twant, n_cases, quick, rnd)
    # dedup: a second copy of the ramp makes the writer reference earlier segments instead of storing them
    dfiles = tfiles + [("z/ramp2.bin", tfiles[-1][1])]
    dd = build2(work / "fz2_d.vfa", dfiles, coder=3, filt=None, solid=True, chunk_size=1 << 17, cdc=True)
    with vx.open_container(str(dd)) as c:
        c.unlock(None); ents = {e["path"]: e for e in c.entries}
        inside = lambda x, y: x[0] == y[0] and y[1] <= x[1] and x[1] + x[2] <= y[1] + y[2]
        check("fuzz target really uses dedup (part of ramp2.bin points into ramp.bin's stored bytes)",
              any(inside(x, y) for x in ents["z/ramp2.bin"]["extents"] for y in ents["z/ramp.bin"]["extents"]),
              str(ents["z/ramp2.bin"]["extents"])[:200])
    run_fuzz([("vfa2 vulp-lz, solid, dedup", dd, None, (True, False))],
             {p: hashlib.sha256(d).hexdigest() for p, d in dfiles}, n_cases, quick, rnd)
    # the oracle must be able to fail: an intact archive judged against the wrong expectation must read as WRONG
    bogus = dict(want); bogus["z/a.txt"] = "0" * 64
    check("fuzz oracle self-test: a wrong expectation is reported as WRONG",
          _fuzz_worker((targets[0][1].read_bytes(), True, None, bogus))[0] == "WRONG")
    # structure fuzz: mutate the index, keep every CRC and the digest valid -> exercises the parser and the
    # cross-checks, not just the checksums. Oracle: refuse or extract, never crash/hang/escape.
    jobs, labels = [], []
    for k in range(n_cases):
        def mut(raw, k=k):
            b = bytearray(raw); m, d = mutate(bytes(b), rnd)
            labels.append("index:" + d); return m
        p = build2(work / "fz2_struct.vfa", files, index_mut=mut)
        jobs.append((p.read_bytes(), True, None, None))
    res = run_jobs(jobs, labels)
    bad = [(i, labels[i], r) for i, r in enumerate(res) if r[0] in ("WRONG", "CRASH", "HANG", "ESCAPE")]
    for j, lab, r in bad[:10]:
        FAILDIR.mkdir(exist_ok=True); fn = FAILDIR / f"struct_{j}.vfa"
        fn.write_bytes(jobs[j][0]); print(f"      {r[0]} {lab}: {r[1][:400]}  -> {fn.name}")
    counts = {k: sum(1 for r in res if r[0] == k) for k in ("refused", "accepted", "CRASH", "HANG", "ESCAPE")}
    check(f"vfa2 structure fuzz (index mutated, CRCs+digest recomputed): {len(jobs)} cases {counts}", not bad)

# ================================================================ VFA2 codec (M3): C core vs reference, native builds

FILTER_CONFIGS = [(0, b""), (1, b"\x01"), (1, b"\x02"), (1, b"\x04"), (1, b"\x20"), (2, b"\x02\x00"), (2, b"\x04\x00"),
                  (2, b"\x08\x00"), (2, b"\x10\x00"), (2, b"\x02\x01"), (2, b"\x04\x01"), (2, b"\x08\x01"), (2, b"\x10\x01"),
                  (3, b""), (4, b"")]

def codec_cases(corpus):
    rnd = random.Random(31337); B = 1 << 17
    cases = {"empty": b"", "1 byte": b"\x00", "2 symbols": b"ab" * 3, "single symbol x B+1": b"z" * (B + 1),
             "all 256 values": bytes(range(256)) * 3, "random 5000": rnd.randbytes(5000), "block B-1": rnd.randbytes(B - 1),
             "skewed B+7": bytes(rnd.choice(b"aaaaaaab\x00\xff") for _ in range(B + 7)),
             "3 symbols 2B": bytes(rnd.randrange(3) for _ in range(2 * B)),
             "x86 calls": b"".join(b"\x55\xe8" + struct.pack("<i", rnd.randrange(-5000, 5000)) + b"\x90" for _ in range(3000)),
             "arm64 BL": b"".join(struct.pack("<I", 0x94000000 | rnd.randrange(1 << 26)) for _ in range(3000)),
             "int32 series": b"".join(struct.pack("<i", 1000 + i * 3 + rnd.randrange(4)) for i in range(9000))}
    for f in sorted(corpus.rglob("*")):
        if f.is_file(): cases[f"corpus/{f.name} (64 KiB)"] = f.read_bytes()[:1 << 16]
    return cases

def t2_codec(work, corpus):
    import vfa2 as V2, vulp_ref as R
    try:
        import _vulp as C
    except ImportError:
        check("vfa2 codec: the _vulp C extension is built (python build_vulp.py)", False, "not importable"); return
    check(f"vfa2 codec: vfa2 uses the C extension (NATIVE={V2.NATIVE})", V2.NATIVE)
    mism = []; n = 0
    for name, d in codec_cases(corpus).items():
        for fid, p in FILTER_CONFIGS:
            fc = C.filter_fwd(fid, p, d); n += 1
            if fc != R.filter_fwd(fid, p, d): mism.append(f"filter {fid}/{p.hex()} fwd on {name}")
            if C.filter_inv(fid, p, fc) != d or R.filter_inv(fid, p, fc) != d: mism.append(f"filter {fid}/{p.hex()} inverse on {name}")
            if C.cost(fc) != R.cost(fc): mism.append(f"cost on {name}")
        ec = C.tans_encode(d); n += 1
        if ec != R.tans_encode(d): mism.append(f"tans_encode on {name}")
        if C.tans_decode(ec, len(d)) != d or R.tans_decode(ec, len(d)) != d: mism.append(f"tans_decode on {name}")
    check(f"vfa2 codec: C == pure-Python reference, bit for bit ({n} encode/filter runs, every filter config)", not mism, str(mism[:5]))
    # adversarial: short strings dense in opcode/marker bytes, where overlapping candidates interact (this caught a
    # non-bijective BCJ-x86 rule that both implementations shared: corpus data alone did not)
    rnd = random.Random(808); bad = []
    for k in range(4000):
        x = bytes(rnd.choice(b"\xe8\xe9\x00\xff\x94\x97\x01\x34") for _ in range(rnd.randrange(1, 48)))
        for fid, p in ((3, b""), (4, b""), (1, b"\x01"), (2, b"\x02\x01"), (2, b"\x04\x00")):
            fc = C.filter_fwd(fid, p, x)
            if fc != R.filter_fwd(fid, p, x) or C.filter_inv(fid, p, fc) != x or R.filter_inv(fid, p, fc) != x: bad.append((fid, x.hex()))
    check("vfa2 codec: filters are bijective on 4000 adversarial marker-dense strings (C and reference)", not bad, str(bad[:3]))
    lg = [R.log2_q16(x) for x in (1, 2, 3, 1000, 65536, 2**32 - 1)]
    check("vfa2 codec: integer log2 (Q16) sane: log2(2)=1.0, log2(65536)=16.0, monotonic",
          lg[0] == 0 and lg[1] == 65536 and lg[4] == 16 << 16 and lg == sorted(lg))
    bad = []
    for fid, p in ((0, b"\x00"), (1, b""), (1, b"\x00"), (1, b"\x21"), (2, b"\x03\x00"), (2, b"\x04\x02"), (3, b"\x00"), (5, b""), (6, b""), (-1, b"")):
        for impl in (C, R):
            try: impl.filter_fwd(fid, p, b"abc"); bad.append((impl.__name__, fid, p))
            except ValueError: pass
            try: impl.filter_inv(fid, p, b"abc"); bad.append((impl.__name__, fid, p))
            except ValueError: pass
    check("vfa2 codec: malformed filter ids/params are refused by both implementations", not bad, str(bad))
    # corrupt tANS payloads: both decoders raise ValueError or return bytes; never anything else
    rnd = random.Random(99); src = codec_cases(corpus)["skewed B+7"][:40000] + b"tail" * 3000
    enc = C.tans_encode(src); stats = {"refused": 0, "identical": 0, "different": 0}; crash = []
    for k in range(3000):
        m, _ = mutate(enc, rnd); size = len(src) if k % 5 else rnd.randrange(len(src) + 2)
        for impl in ((C,) if k % 20 else (C, R)):
            try: out = impl.tans_decode(m, size); stats["identical" if out == src else "different"] += 1
            except ValueError: stats["refused"] += 1
            except Exception as e: crash.append(f"{impl.__name__}: {e!r}")
    check(f"vfa2 codec: corrupted tANS payloads never crash either decoder {stats} "
          "('different' output is caught by the chunk CRC32)", not crash, str(crash[:3]))
    agree = []
    for k in range(400):
        m, _ = mutate(enc, rnd)
        res = []
        for impl in (C, R):
            try: res.append(impl.tans_decode(m, len(src)))
            except ValueError: res.append("refused")
        if res[0] != res[1]: agree.append(k)
    check("vfa2 codec: C and reference decoders agree on every corrupted payload (accept/refuse and bytes)", not agree, str(agree[:5]))
    # segmented filter: strict parameters
    segbad = [b"", struct.pack("<I", 0), struct.pack("<I", 1) + V2.SEG.pack(0, 0, 0), struct.pack("<I", 1) + V2.SEG.pack(3, 6, 0),
              struct.pack("<I", 1) + V2.SEG.pack(3, 9, 0), struct.pack("<I", 1) + V2.SEG.pack(2, 0, 0),
              struct.pack("<I", 1) + V2.SEG.pack(3, 0, 0) + b"x", struct.pack("<I", 2) + V2.SEG.pack(3, 0, 0),
              struct.pack("<I", 1) + V2.SEG.pack(3, 1, 1), struct.pack("<I", 0xFFFFFFFF)]
    acc = []
    for prm in segbad:
        try: V2.FILTERS[V2.SEGMENTED].decode(prm, b"abc", 3); acc.append(prm.hex())
        except vx.VFAError: pass
    check("vfa2 codec: malformed segmented-filter parameters are refused", not acc, str(acc))
    # every filter, forced, through the real CLI (non-solid and solid)
    for spec in ("none", "delta:2", "shuffle:4", "bitshuffle:8", "bcj-x86", "bcj-arm64"):
        for solid in ([], ["--solid"]):
            arc = work / f"v2f_{spec.replace(':', '_')}_{len(solid)}.vfa"
            r = vfa("c", arc, corpus.name, "--format", "vfa2", "--filter", spec, *solid, cwd=corpus.parent)
            ok, why = extract_cmp(arc, corpus, work) if r.returncode == 0 else (False, r.stderr[-300:])
            check(f"vfa2 --filter {spec}{' --solid' if solid else ''}: round-trip", ok, why)
    # auto routing really chooses filters, records why, and the segmented filter appears in a mixed solid chunk
    mixed = work / "mixed"; shutil.rmtree(mixed, ignore_errors=True); (mixed / "m").mkdir(parents=True)
    (mixed / "m/ramp.bin").write_bytes(bytes((i * 3) & 0xFF for i in range(1 << 20)))
    (mixed / "m/noise.bin").write_bytes(random.Random(4).randbytes(1 << 20))
    (mixed / "m/ints.bin").write_bytes(b"".join(struct.pack("<I", 7 * i) for i in range(1 << 18)))
    arc = work / "v2mixed.vfa"; vfa("c", arc, "m", "--format", "vfa2", "--solid", cwd=mixed)
    ok, why = extract_cmp(arc, mixed / "m", work)
    with vx.open_container(str(arc)) as c:
        c.unlock(None); rt = c.routing()
        segs = rt[0].get("segments", []) if rt else []
        check(f"vfa2 auto routing: mixed solid chunk -> {rt[0]['filter'] if rt else '?'} "
              f"[{', '.join(sg['filter'] for sg in segs)}], round-trip", ok and len(segs) >= 2 and all(sg.get("why") for sg in segs), why)
    # a malformed (but checksummed) ROUTING record is ignored, never a crash: it is debug information only
    for i, bad in enumerate((b'{"chunks":1}', b'[1,2]', b'{"chunks":[1,"x",{"chunk":"0","filter":7,"stored":[1]}]}', b'{"chunks":[{"chunk":[]},{"chunk":{}},{"chunk":true}]}', b"\xff\xfe", b"null")):
        p = build2(work / f"v2badrt{i}.vfa", [("z/a.txt", b"routing " * 500)], records=[(V2.XR_ROUTING, 0, bad)])
        r = vfa("l", p, "--routing", expect=None)
        check(f"vfa2 malformed ROUTING record {bad[:40]!r} is ignored by 'vfa l --routing'", r.returncode == 0 and "Traceback" not in r.stderr, r.stderr[-300:])
    r = vfa("l", arc, "--routing")
    check("vfa2 'vfa l --routing' prints each chunk's filter and reason", r.returncode == 0 and "segments with different filters" in r.stdout, r.stdout[-300:])
    # incompressible data: tANS output would be larger -> stored, and the reason says so
    arc = work / "v2rand.vfa"; vfa("c", arc, "m/noise.bin", "--format", "vfa2", cwd=mixed)
    with vx.open_container(str(arc)) as c:
        c.unlock(None); rt = c.routing()
        check("vfa2 incompressible chunk falls back to 'stored', and the routing record says why",
              c.chunks[0][3] == 0 and rt and "stored instead" in rt[0]["why"], str(rt)[:300])
    # the pure-Python reference decoder reads what the C encoder wrote (the stub's fallback path)
    arc = build2(work / "v2ref.vfa", [("z/a.bin", codec_cases(corpus)["int32 series"]), ("z/b.txt", b"hello tans " * 900)], coder=1, filt=None, solid=True)
    saved = V2._native; V2._native = R
    try:
        out = work / "v2ref_out"; shutil.rmtree(out, ignore_errors=True); open_extract(arc, out)
        check("vfa2 pure-Python reference decoder extracts a C-encoded archive",
              (out / "z/b.txt").read_bytes() == b"hello tans " * 900 and (out / "z/a.bin").read_bytes() == codec_cases(corpus)["int32 series"])
    finally: V2._native = saved

# ---- native builds

NATIVE_SRC = ["vulp/vulp.c", "vulp/vulp_lz.c", "vulp/vulp_cm.c", "vulp/vulp_stl.c", "vulp/vulp_obj.c", "vulp/vulp_zip.c", "vulp/vulp_rs.c", "vulp/vulp_mesh.c", "vulp/vulpcli.c"]
FP_TYPES = re.compile(r"\b(float|double|_Float\d+|__fp16|_Complex|fenv_t)\b|#\s*include\s*<(math|fenv|tgmath|complex)\.h>|\b(fabs|sqrt|pow|exp|log|log2|floor|ceil|round)\s*\(")
# x86 floating-point arithmetic/conversion (SSE/AVX scalar+packed, x87). Plain moves/bitwise (movaps, pxor) are integer-safe.
FP_INSN = re.compile(r"\b(v?(add|sub|mul|div|sqrt|min|max|rcp|rsqrt|round|cmp|comi|ucomi|h?addsub|hadd|hsub|dp)(ss|sd|ps|pd)|"
                     r"v?cvt\w+|vfn?m(add|sub)\w+|f(ld|st|stp|add|addp|sub|subp|subr|mul|mulp|div|divp|divr|ild|ist|istp|isttp|"
                     r"com|comp|ucom|ucomi|comi|sqrt|abs|chs|xch|init|ninit|ldz|ld1|rndint|scale|prem|sin|cos|patan|yl2x)\w*)\b")

def strip_c_comments(src: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", " ", src, flags=re.S)

def compilers():
    """[(label, argv-builder)] for every C compiler available here. MSVC needs a developer environment (vcvars64)."""
    out = []
    if os.name == "nt":
        try:
            import build_vulp; env = build_vulp.msvc_env()      # a working toolchain only (see msvc_env)
            cl = build_vulp.msvc_tool(env, "cl") if env else None
        except Exception: env = cl = None
        if env and cl:
            def msvc(srcs, exe, opt, env):
                objdir = pathlib.Path(str(exe) + "_obj"); objdir.mkdir(parents=True, exist_ok=True)
                if str(exe).endswith(".o"):           # object only (for the instruction scan)
                    return [cl, "/nologo", opt, "/W4", "/c", f"/Fo{exe}", *srcs], env
                return [cl, "/nologo", opt, "/W4", f"/Fe{exe}", f"/Fo{objdir}\\", *srcs], env
            for opt in ("/Od", "/O2"):
                out.append((f"msvc {opt}", lambda srcs, exe, opt=opt, env=env: msvc(srcs, exe, opt, env)))
    seen = set()
    for cc in ("gcc", "clang", "cc"):                  # 'cc' only if it is not one of the others
        path = shutil.which(cc)
        if not path or os.path.realpath(path) in seen: continue
        seen.add(os.path.realpath(path))
        for opt in ("-O0", "-O3", "-O3 -march=native -ffast-math"):
            def gnu(srcs, exe, cc=cc, opt=opt):
                if str(exe).endswith(".o"): return [cc, "-std=c99", *opt.split(), "-c", "-o", str(exe), *srcs], None
                return [cc, "-std=c99", *opt.split(), "-o", str(exe), *srcs], None
            out.append((f"{cc} {opt}", gnu))
    return out

def t2_native(work, corpus):
    srcs = [str(HERE / s) for s in NATIVE_SRC]
    # 1. source lint: no floating-point types or math in the codec (C) ...
    hits = []
    for f in ["vulp/vulp.c", "vulp/vulp_lz.c", "vulp/vulp_cm.c", "vulp/vulp_stl.c", "vulp/vulp_obj.c", "vulp/vulp_zip.c", "vulp/vulp_rs.c", "vulp/vulp_mesh.c", "vulp/vulp.h", "vulp/vulpcli.c", "vulp/vulpmodule.c"]:
        for ln, line in enumerate(strip_c_comments((HERE / f).read_text()).splitlines(), 1):
            if FP_TYPES.search(line): hits.append(f"{f}:{ln}: {line.strip()}")
    check("native: no float/double/<math.h> in the C codec sources", not hits, str(hits[:5]))
    # the instruction scan must not count bitwise/move SSE ops (compilers zero registers with xorps etc.)
    check("native: FP-instruction scan ignores bitwise SSE ops (xorps, vxorps, andps, andnps, orps, blendvps, movaps)",
          not any(FP_INSN.search(f"\t{i} %xmm0,%xmm0") for i in ("xorps", "vxorps", "andps", "andnps", "orps", "vorpd", "blendvps", "movaps", "pxor")))
    # ... and none in the Python compress/decompress path (AST: no float literals, no true division, no float()/math)
    import ast
    targets = {"vulp_ref.py": None, "vfa2.py": {"classify", "route", "units", "_sample", "_hint", "seg_pack", "seg_unpack",
                                                "_seg_apply", "_tans_encode", "_tans_decode", "_filter_codec", "_stored_encode",
                                                "_stored_decode", "_flush", "chunk_data", "filter_label", "parse_filter",
                                                "_lz_encode", "_lz_decode", "_cm_encode", "_cm_decode", "cm_bits",
                                                "_code_hints", "_segment", "_reference", "_resume", "_in_base", "_drop_replaced",
                                                "_append", "add_file", "_chunk", "_mesh_part", "_add_stl", "_add_whole", "is_obj", "_obj_decode", "_encode_obj_chunk", "obj_model_bytes", "_mesh_wins",
                                                "is_3mf", "mf_text_limit", "mf_model_bytes", "is_ply", "mesh_model_bytes", "_mesh_decode", "_array", "_ply_layouts", "_encode_ply_chunk", "scene_limit", "scene_model_bytes", "_scene_decode", "is_fbx", "_fbx_sizes", "_fbx_arrays", "_fbx_meshes", "_fbx_split", "_fbx_image", "_encode_fbx_chunk", "_encode_scene_chunk", "is_glb", "_glb_arrays", "_glb_image", "_encode_glb_chunk",
                                                "_mf_stream", "_mf_decode", "_mf_split", "_encode_3mf_chunk", "stl_triangles", "_stl_encode",
                                                "_stl_decode", "_encode_stl_chunk", "stl_model_bytes"}}
    hits = []
    for fname, funcs in targets.items():
        tree = ast.parse((HERE / fname).read_text())
        nodes = []
        if funcs is None: nodes = [tree]
        else:
            found = {n.name: n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
            missing = funcs - set(found)
            if missing: hits.append(f"{fname}: lint target functions not found: {sorted(missing)}")
            nodes = [found[k] for k in funcs if k in found]
        for root in nodes:
            for n in ast.walk(root):
                if isinstance(n, ast.Constant) and isinstance(n.value, float): hits.append(f"{fname}:{n.lineno} float literal")
                if isinstance(n, (ast.BinOp, ast.AugAssign)) and isinstance(n.op, ast.Div): hits.append(f"{fname}:{n.lineno} true division '/'")
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("float", "round", "pow"): hits.append(f"{fname}:{n.lineno} {n.func.id}()")
                if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "math": hits.append(f"{fname}:{n.lineno} math.{n.attr}")
    check("native: no floating point in the Python codec path (vulp_ref.py, vfa2 classifier/coder glue; AST-checked)", not hits, str(hits[:5]))
    # 2. build the standalone codec with every compiler at -O0 and -O3; all must print identical digests
    comps = compilers(); builds = []
    for label, mk in comps:
        exe = work / ("vulpcli_" + re.sub(r"\W+", "_", label) + (".exe" if os.name == "nt" else ""))
        argv, env = mk(srcs, exe)
        r = subprocess.run(argv, capture_output=True, text=True, env=env, cwd=work)
        if r.returncode == 0 and exe.exists(): builds.append((label, exe, env))
        else: print(f"      build failed: {label}: {(r.stdout + r.stderr)[-300:]}")
    # inputs get plain ASCII names: vulpcli uses fopen(), which on Windows cannot open non-ASCII paths
    inputs = []; ind = work / "native_in"; ind.mkdir(parents=True, exist_ok=True)
    def add_input(data):
        dst = ind / f"in{len(inputs):03d}.bin"; dst.write_bytes(data); inputs.append(dst)
    add_input(stl_file(stl_sphere(40))); add_input(obj_text(12)); add_input(xml_text(12)); add_input(ply_file(20, normals=True, colour=True))     # first, so the sanitizer runs below include real meshes
    for f in sorted(p for p in corpus.rglob("*") if p.is_file()):
        add_input(f.read_bytes()[:1 << 20])
    smp = HERE / "sample"
    if smp.is_dir():
        for f in sorted(p for p in smp.rglob("*") if p.is_file()):
            data = f.read_bytes(); add_input(data[:1 << 20] + data[len(data) // 2:len(data) // 2 + (1 << 20)])
    outs = {}
    for label, exe, env in builds:
        r = subprocess.run([str(exe), "digest", *map(str, inputs)], capture_output=True, text=True, env=env)
        outs[label] = (r.returncode, r.stdout)
        if r.returncode: print(f"      {label}: exit {r.returncode} {r.stdout[-300:]}{r.stderr[-300:]}")
    if len(builds) < 2:
        skip("native: identical output across compilers and -O0/-O3", f"only {len(builds)} working build(s): {[b[0] for b in builds]}")
    else:
        ref = next(iter(outs.values()))
        same = all(v == ref for v in outs.values()) and ref[0] == 0
        check(f"native: {len(builds)} builds ({', '.join(outs)}) give identical tANS/filter/cost output on {len(inputs)} inputs, all round-trip",
              same, str({k: v[1][:120] for k, v in outs.items()}))
        # and the Python extension (built by setuptools with its own flags) agrees with the standalone builds
        try:
            import _vulp as C, zlib
            lines = []
            for f in inputs:
                d = f.read_bytes(); h = 0; tl = 0
                for i, (fid, p) in enumerate([(0, b""), (1, b"\x01"), (1, b"\x02"), (1, b"\x04"), (2, b"\x02\x00"), (2, b"\x04\x00"), (2, b"\x08\x00"),
                                              (2, b"\x04\x01"), (2, b"\x08\x01"), (2, b"\x10\x01"), (3, b""), (4, b"")]):
                    fl = C.filter_fwd(fid, p, d); e = C.tans_encode(fl)
                    if i == 0: tl = len(e)
                    h = zlib.crc32(struct.pack("<Q", C.cost(fl)), h); h = zlib.crc32(fl, h); h = zlib.crc32(e, h)
                lz = C.lz_encode(d, 6)                 # None: did not fit in len+4096 -> the CLI uses the full bound
                if lz is None: lz = b""
                h = zlib.crc32(lz, h)
                lz9 = C.lz_encode(d, 9)                # the optimal parser
                h = zlib.crc32(lz9 if lz9 is not None else b"", h)
                cuts = C.cdc(d, 2048, 13, 65536)
                h = zlib.crc32(b"".join(struct.pack("<Q", c) for c in cuts), h)
                cm = C.cm_encode(d[:65536], 16)        # vulp-cm on a prefix (vulpcli CM_DIGEST, CM_BITS)
                cm = cm if cm is not None else b""
                h = zlib.crc32(cm, h)
                m = d[:65536]; pre = 84 if len(m) >= 84 else 0; st = []
                for places in (0, 4):                  # vulp-stl on the same prefix
                    st.append(C.stl_encode(m, places, pre, (len(m) - pre) // 50) or b""); h = zlib.crc32(st[-1], h)
                ob = C.obj_encode(m) or b""; h = zlib.crc32(ob, h)      # and vulp-obj
                xm = C.obj_encode(m, 1) or b""; h = zlib.crc32(xm, h); zn = 0
                mm, mr = C.mesh_encode(m, mesh_layout(len(m))) or (b"", b""); h = zlib.crc32(mr, zlib.crc32(mm, h))
                for how in (0x01, 0x03, 0x04, 0x06, 0x09, 0x11, 0x19, 0x22, 0x26, 0x2a):   # vulpcli ZIPS, written by the reference
                    zz = deflated(m, how) if len(m) < 20000 else c_deflated(C, m, how); zn += len(zz); h = zlib.crc32(zz, h)
                lines.append(f"size={len(d)} tans={tl} lz={len(lz)} cdc={len(cuts)} cm={len(cm)} stl0={len(st[0])} stl4={len(st[1])} obj={len(ob)} xml={len(xm)} mesh={len(mm)} zip={zn} digest={h:08x}")
            check("native: the _vulp extension (as bundled into the stubs) matches the standalone builds", "\n".join(lines) + "\n" == ref[1],
                  f"{lines[:2]} vs {ref[1].splitlines()[:2]}")
        except ImportError:
            check("native: the _vulp extension is built", False, "not importable")
    # 3. no floating-point instructions in the compiled codec (objdump / dumpbin)
    objs = []
    for label, mk in comps:
        if "O0" in label or "Od" in label: continue
        for src in ("vulp/vulp.c", "vulp/vulp_lz.c", "vulp/vulp_cm.c", "vulp/vulp_stl.c", "vulp/vulp_obj.c", "vulp/vulp_zip.c", "vulp/vulp_rs.c", "vulp/vulp_mesh.c"):
            obj = work / ("obj_" + re.sub(r"\W+", "_", label + "_" + src) + ".o")
            argv, env = mk([str(HERE / src)], obj)
            r = subprocess.run(argv, capture_output=True, text=True, env=env, cwd=work)
            if r.returncode == 0: objs.append((label, obj, env, src))
            else: check(f"native: {src} compiles with {label}", False, (r.stdout + r.stderr)[-300:])
    scanned = 0
    for label, obj, env, src in objs:
        if label.startswith("msvc"):
            import build_vulp; db = build_vulp.msvc_tool(env, "dumpbin")
            if not db: continue
            cmd = [db, "/disasm", str(obj)]
        elif shutil.which("objdump"): cmd = ["objdump", "-d", "--no-show-raw-insn", str(obj)]
        else: continue
        r = subprocess.run(cmd, capture_output=True, text=True, env=env)
        if r.returncode != 0 or len(r.stdout) < 1000: continue
        found = sorted({m.group(0) for line in r.stdout.splitlines() if "\t" in line or label.startswith("msvc")
                        for m in [FP_INSN.search(line.split("\t", 2)[-1] if "\t" in line else line)] if m})
        scanned += 1
        check(f"native: no floating-point instructions in {src} compiled by {label}", not found, str(found[:10]))
    if not scanned: skip("native: floating-point instruction scan", "no disassembler (objdump / dumpbin) found")
    elif objs:
        # oracle self-test: the same scan must flag a function that really uses floating point
        label, _, env, _src = objs[0]; probe = work / "fp_probe.c"; pobj = work / "fp_probe.o"
        probe.write_text("double vfa_probe(double a, int b) { return a * 1.5 + (double)b; }\n")
        mk = dict(comps)[label]; argv, env = mk([str(probe)], pobj)
        subprocess.run(argv, capture_output=True, env=env, cwd=work)
        if label.startswith("msvc"):
            import build_vulp; cmd = [build_vulp.msvc_tool(env, "dumpbin") or "dumpbin", "/disasm", str(pobj)]
        else: cmd = ["objdump", "-d", "--no-show-raw-insn", str(pobj)]
        out = subprocess.run(cmd, capture_output=True, text=True, env=env).stdout if pobj.exists() else ""
        found = {m.group(0) for line in out.splitlines() for m in [FP_INSN.search(line.split("\t", 2)[-1] if "\t" in line else line)] if m}
        check(f"native: FP-instruction scan self-test flags real floating point ({label}: {sorted(found)[:4]})", bool(found))
        check("native: source lint self-test flags 'double' / <math.h>", bool(FP_TYPES.search("static double x;")) and
              bool(FP_TYPES.search("#include <math.h>")) and not FP_TYPES.search("uint32_t doubled_count;"))
    # 4. sanitizer build (gcc/clang -fsanitize=address,undefined): encoder digest + decoder fuzz must be clean
    san = None
    if os.name != "nt":
        for cc in ("gcc", "clang"):
            if not shutil.which(cc): continue
            exe = work / f"vulpcli_san_{cc}"
            r = subprocess.run([cc, "-std=c99", "-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                                "-fno-omit-frame-pointer", "-o", str(exe), *srcs], capture_output=True, text=True)
            if r.returncode == 0 and subprocess.run([str(exe)], capture_output=True).returncode == 2: san = (cc, exe); break
    if not san:
        skip("native: ASan+UBSan fuzz of the C decoder", "no compiler with working sanitizer runtimes (Windows: run on Linux/WSL)")
    else:
        cc, exe = san; logs = []
        r = subprocess.run([str(exe), "digest", *map(str, inputs[:12])], capture_output=True, text=True); logs.append(r)
        for i, f in enumerate([x for x in inputs if x.stat().st_size > 1000][:6]):
            logs.append(subprocess.run([str(exe), "fuzz", str(f), "4000", str(i + 1)], capture_output=True, text=True))
        ok = all(l.returncode == 0 and "runtime error" not in l.stderr and "Sanitizer" not in l.stderr for l in logs)
        summary = "; ".join(l.stdout.strip().split(": ", 1)[-1] for l in logs[1:3])
        check(f"native: {cc} ASan+UBSan build: encoder on {min(12, len(inputs))} inputs + {4000 * (len(logs) - 1)} corrupted "
              f"decodes, no sanitizer report ({summary} ...)", ok, "".join(l.stderr[-600:] for l in logs if l.returncode or l.stderr))

    # 5. clang UBSan in trap mode: needs no sanitizer runtime and catches what gcc's UBSan lets through
    #    (e.g. arithmetic on a NULL pointer, NULL + 0, which clang checks and gcc does not)
    if os.name != "nt" and shutil.which("clang"):
        exe = work / "vulpcli_ubtrap"
        r = subprocess.run(["clang", "-std=c99", "-O1", "-g", "-fsanitize=undefined", "-fsanitize-trap=undefined",
                            "-o", str(exe), *srcs], capture_output=True, text=True)
        if r.returncode:
            check("native: clang UBSan (trap mode) build", False, r.stderr[-600:])
        else:
            logs = [subprocess.run([str(exe), "digest", *map(str, inputs[:12])], capture_output=True, text=True)]
            for i, f in enumerate([x for x in inputs if x.stat().st_size > 1000][:6]):
                logs.append(subprocess.run([str(exe), "fuzz", str(f), "2000", str(i + 1)], capture_output=True, text=True))
            check(f"native: clang UBSan (trap mode): encoder on {min(12, len(inputs))} inputs + {2000 * (len(logs) - 1)} "
                  f"corrupted decodes, no trap", all(l.returncode == 0 for l in logs),
                  "; ".join(f"rc={l.returncode} {l.stderr[-200:]}" for l in logs if l.returncode))
    else:
        skip("native: clang UBSan (trap mode)", "no clang (Windows: run on Linux/WSL)")

# ================================================================ VFA2 recovery data (vfa2_recovery.py)

def t2_recovery(work, corpus, quick):
    """Recovery data: the archive inside is untouched, damage within the promised limits is always repaired to the same
    bytes, and anything else is refused, never repaired wrongly."""
    import vfa2 as V2, vfa2_recovery as RC, vulp_ref as R
    rnd = random.Random(2027); d = work / "rec"; shutil.rmtree(d, ignore_errors=True); d.mkdir(); q = d / "in.vfa"; o = d / "out.vfa"
    def protect(data, percent):
        q.write_bytes(data)
        with open(q, "r+b") as f: lay = RC.add(f, percent)
        return q.read_bytes(), lay
    def repair(data):
        """Repaired bytes, b"" if nothing was wrong, or the error text."""
        q.write_bytes(data)
        try:
            with open(o, "w+b") as f: RC.repair(str(q), f, str(o))
        except vx.VFAError as e: return str(e)
        return o.read_bytes()
    # 1. arithmetic
    if V2.NATIVE:
        bad = [(r, c, n) for r, c, n in ((1, 1, 1), (3, 5, 7), (8, 9, 4096), (13, 242, 4099), (127, 128, 64), (255, 255, 3))
               for m, x in [(rnd.randbytes(r * c), rnd.randbytes(c * n))] if V2._native.rs_apply(m, r, x, n) != R.rs_apply(m, r, x, n)]
        check("vfa2 recovery: C and reference matrix products agree", not bad, str(bad))
    else: skip("vfa2 recovery: C and reference matrix products agree", V2.NATIVE_PROBLEM)
    import itertools
    k, m = 6, 4; data = rnd.randbytes(k * 16); par = V2._native.rs_apply(RC._coefficients(range(m), k), m, data, 16); bad = 0
    for e in range(1, m + 1):
        for lost in itertools.combinations(range(k), e):
            for rows in itertools.combinations(range(m), e):
                x = bytearray(data)
                for c, r in zip(lost, rows): x[c * 16:c * 16 + 16] = par[r * 16:r * 16 + 16]
                bad += V2._native.rs_apply(RC._decoder(k, list(lost), list(rows)), e, x, 16) != b"".join(data[c * 16:c * 16 + 16] for c in lost)
    check("vfa2 recovery: any blocks of a group are computed from any equally many parity blocks", not bad, str(bad))
    # 2. layouts
    foot = lambda n: (lambda b: b + struct.pack("<I", V2.crc32(b)) + V2.END_MAGIC)(V2.FOOT.pack(50, 1, n, 1, bytes(32))); bad = []
    for n in (117, 511, 513, 10_000, 99_999, 10 ** 6, 10 ** 8, 10 ** 10, 10 ** 13):
        for pc in (1, 2, 5, 10, 33, 50, 99, 100):
            l = RC.Layout.plan(foot(n), pc); got = RC.Layout.parse(RC.HEAD.pack(RC.MAGIC, l.k, l.m, l.log, pc, l.groups, l.packets - 1, l.footer, 0))
            if got is None or got[1] != l.packets - 1 or l.k * l.groups < l.blocks or l.k + l.m > 255: bad.append((n, pc))
            if n >= 10 ** 6 and not n * pc // 100 <= l.size <= n * pc * 13 // 1000 + 3 * l.packet * l.groups: bad.append((n, pc, l.size))
    check("vfa2 recovery: every size and percentage gives a valid layout of about the size asked for", not bad, str(bad))
    # 3. damage at library level
    files = [("z/a.bin", rnd.randbytes(150_000)), ("z/b.txt", b"text " * 9000), ("z/c.bin", rnd.randbytes(90_001)), ("z/e", b"")]
    plain = build2(d / "p.vfa", files).read_bytes(); tiny = build2(d / "t.vfa", [("z/a", b"hi")]).read_bytes()
    wrong = []; n_ok = 0; not_exact = lambda r, full: r not in (b"", full) if isinstance(r, bytes) else False
    for name, arc, pc in (("5%", plain, 5), ("30%", plain, 30), ("100%", plain, 100), ("tiny", tiny, 5)):
        full, lay = protect(arc, pc)
        if full[lay.size:] != arc: wrong.append((name, "the archive changed"))
        if protect(arc, pc)[0] != full: wrong.append((name, "not deterministic"))
        if repair(full) != b"": wrong.append((name, "undamaged file not recognised"))
        L = len(full); reach = min(lay.reach, L - lay.packet); cuts = {0, lay.size, lay.size - reach // 2, L - reach, L - 1, lay.size - 1}
        cuts |= {rnd.randrange(L) for _ in range(12 if quick else 60)}
        for at in cuts:                                  # one damaged place, as long as is promised, anywhere
            at = max(0, min(at, L - 1)); b = bytearray(full); end = min(L, at + reach)
            b[at:end] = rnd.randbytes(end - at) if at & 1 else bytes(end - at); r = repair(bytes(b)); n_ok += 1
            only_packets = end <= lay.size and "itself is undamaged" in str(r)       # no packet is left, and none is needed
            if r != full and bytes(b) != full and not only_packets: wrong.append((name, "burst", at, r if isinstance(r, str) else len(r)))
        for cut in (1, 66, reach // 2, reach):           # missing at the end, missing at the start, junk at the end
            for what, b in (("truncated", full[:L - cut]), ("front missing", full[cut:]), ("junk after", full + bytes(cut)), ("missing in the packets", full[:300] + full[300 + cut:])):
                r = repair(b); n_ok += 1
                if r != full and not (what == "missing in the packets" and "itself is undamaged" in str(r)): wrong.append((name, what, cut, r if isinstance(r, str) else len(r)))
        if name != "tiny":
            for _ in range(4 if quick else 20):          # bytes lost or inserted in the middle of the archive: the rest moves
                at = rnd.randrange(lay.size + 1, L); n = rnd.randrange(1, max(2, reach // 2))
                for what, b in (("deleted", full[:at] + full[at + n:]), ("inserted", full[:at] + rnd.randbytes(n) + full[at:])):
                    r = repair(b); n_ok += 1
                    if r != full: wrong.append((name, what, at, n, r if isinstance(r, str) else len(r)))
            b = bytearray(full)                          # one bad byte in M blocks of every group, all packets intact
            for g in range(lay.groups):
                for c in rnd.sample(range(lay.k - 1), min(lay.m, lay.k - 1)): b[lay.size + ((c * lay.groups + g) << lay.log) + 5] ^= 1
            if repair(bytes(b)) != full: wrong.append((name, "scattered"))
            b = bytearray(full)                          # one packet of each group is left, and one block is bad
            for n in range(lay.groups, lay.packets): b[n * lay.packet + 1000 % lay.packet] ^= 1
            b[lay.size + 7] ^= 1
            if repair(bytes(b)) != full: wrong.append((name, "one packet left"))
            if lay.m + 1 < lay.k:                        # one block too many
                b = bytearray(full)
                for c in range(lay.m + 1): b[lay.size + ((c * lay.groups) << lay.log) + 5] ^= 1
                if "Too much is damaged" not in str(repair(bytes(b))): wrong.append((name, "beyond repair"))
    check(f"vfa2 recovery: damage within the promised limits is repaired to the same bytes ({n_ok} cases)", not wrong, str(wrong[:5]))
    check("vfa2 recovery: a file without packets is refused", "No usable recovery data" in str(repair(plain)))
    # an archive that holds another archive with recovery data: the inner packets must not be taken for its own
    inner, _ = protect(tiny, 50); nest = build2(d / "n.vfa", [("z/in.vfa", inner), ("z/x", rnd.randbytes(50_000))]).read_bytes(); nested, lay = protect(nest, 10)
    b = bytearray(nested); b[lay.size + 200] ^= 1; r1 = repair(bytes(b)); b = bytearray(nest); b[-9] ^= 1; r2 = repair(bytes(b)); r3 = repair(nest)
    check("vfa2 recovery: packets of an archive inside the archive are not used", r1 == nested and isinstance(r2, str) and isinstance(r3, str), f"{r2!r:.200} {r3!r:.200}")
    # 4. random and crafted damage: the original, or a refusal
    full, lay = protect(plain[:], 20); bad = []; stats = {"repaired": 0, "refused": 0}
    for it in range(60 if quick else 600):
        b = bytearray(full)
        for _ in range(rnd.choice((1, 3, 30, 200))):
            at = rnd.randrange(len(b)) if it % 3 else rnd.randrange(lay.packets) * lay.packet + rnd.randrange(RC.HEAD.size + 9)
            if it % 5 == 4 and len(b) > 9000: del b[at:at + rnd.randrange(3000)]
            elif at < len(b): b[at] = rnd.randrange(256)
        if it % 4 == 0:                                  # a packet with other numbers in it and a valid CRC32
            n = rnd.randrange(lay.packets) * lay.packet; c = bytearray(full[n:n + lay.packet]); c[rnd.choice((4, 5, 6, 7, 8, 9, 12, 13, 19, 90, 1500))] = rnd.randrange(256)
            c[-RC.TAIL.size:-RC.TAIL.size + 4] = struct.pack("<I", V2.crc32(bytes(c[:-RC.TAIL.size]))); b[n:n + lay.packet] = c
        try: r = repair(bytes(b))
        except Exception as e: bad.append((it, repr(e))); continue
        if isinstance(r, str): stats["refused"] += 1
        elif r == full or (r == b"" and bytes(b) == full): stats["repaired"] += 1
        elif it % 4 == 0 and r.endswith(plain): stats["repaired"] += 1      # a forged first packet can change the packets, not the archive
        else: bad.append((it, len(r)))
    check(f"vfa2 recovery: random damage gives the original or a refusal {stats}", not bad and all(stats.values()), str(bad[:5]))
    mine = RC.Layout.plan(foot(500), 5); head = lambda g: RC.HEAD.pack(RC.MAGIC, 1, 2, 9, 5, g, 0, mine.footer, 0)
    check("vfa2 recovery: a packet that claims more groups than there are blocks is ignored", RC.Layout.parse(head(1)) is not None and RC.Layout.parse(head(2)) is None and RC.Layout.parse(head(10 ** 8)) is None)
    import types
    real = RC.shutil; RC.shutil = types.SimpleNamespace(disk_usage=lambda p: types.SimpleNamespace(free=len(full) - 1)); b = bytearray(full); b[-9] ^= 1
    try: r = repair(bytes(b))
    finally: RC.shutil = real
    check("vfa2 recovery: too little space for the repaired copy is said before it is written", "Not enough free space" in str(r) and not o.stat().st_size, str(r)[:200])
    # 5. without the C codec: the same bytes
    code = ("import sys; sys.path.insert(0, sys.argv[1]); sys.modules['_vulp'] = None\nimport vfa2, vfa2_recovery as RC; assert not vfa2.NATIVE\n"
            "with open(sys.argv[2], 'r+b') as f: RC.add(f, 20)\n"
            "b = bytearray(open(sys.argv[2], 'rb').read()); w = bytes(b); b[-5000:] = bytes(5000); open(sys.argv[2], 'wb').write(b)\n"
            "with open(sys.argv[3], 'w+b') as f: RC.repair(sys.argv[2], f, sys.argv[3])\nassert open(sys.argv[3], 'rb').read() == w; open(sys.argv[2], 'wb').write(w)")
    q.write_bytes(plain); r = subprocess.run([PY, "-c", code, str(HERE), str(q), str(o)], capture_output=True, text=True)
    check("vfa2 recovery: without the C codec, the same bytes are written and repaired", r.returncode == 0 and q.read_bytes() == full, r.stderr[-300:])

    # 6. the command line
    env = {"VFA_TEST_PW": "pw"}; pw = ["--password-env", "VFA_TEST_PW", "--kdf-mem-kib", "8192", "--kdf-time", "1", "--kdf-parallel", "1"]; xpw = pw[:2]
    def scribble(path, dst, *places):
        b = bytearray(path.read_bytes())
        for at, n in places: b[at:at + n if at + n else None] = b"\xa5" * n
        dst.write_bytes(b); return dst
    with_, without = d / "w.vfa", d / "wo.vfa"
    vfa("c", without, corpus.name, "--format", "vfa2", cwd=corpus.parent); r = vfa("c", with_, corpus.name, "--format", "vfa2", "--recovery", "10", cwd=corpus.parent)
    ref = with_.read_bytes(); ok, why = extract_cmp(with_, corpus, work); t = vfa("t", with_)
    check("vfa2 recovery: 'c --recovery' puts packets before the same archive; it lists, tests and extracts", r.returncode == 0 and ref.endswith(without.read_bytes())
          and len(ref) > len(without.read_bytes()) and ok and ": OK" in t.stdout.splitlines()[-1] and "Recovery data: 10%" in vfa("l", with_).stdout, f"{why} {t.stdout[-200:]}")
    bad = scribble(with_, d / "bad.vfa", (len(ref) // 2, 3000), (-66, 66)); before = bad.read_bytes(); t = vfa("t", bad, expect=None); x = vfa("x", bad, "-o", d / "no", expect=None)
    r = vfa("r", bad); out = d / "bad.repaired.vfa"
    check("vfa2 recovery: a damaged archive fails with a pointer to 'vfa r', which writes a repaired copy and keeps the damaged file",
          t.returncode and x.returncode and "vfa r" in t.stderr and "vfa r" in x.stderr and r.returncode == 0 and out.read_bytes() == ref and bad.read_bytes() == before, r.stderr[-200:])
    r1 = vfa("r", bad, expect=None); r2 = vfa("r", with_); r3 = vfa("r", without, expect=None)
    check("vfa2 recovery: 'r' never overwrites, writes nothing for an undamaged archive, and refuses one without recovery data",
          r1.returncode and "exists already" in r1.stderr and r2.returncode == 0 and "No damage" in r2.stdout and not (d / "w.repaired.vfa").exists()
          and r3.returncode and "No usable recovery" in r3.stderr and not list(d.glob("*.tmp")))
    for at, what in ((50, "first"), (len(ref) - len(without.read_bytes()) - 50, "last")):
        b = scribble(with_, d / f"pk{what}.vfa", (at, 4)); t = vfa("t", b, expect=None); a = vfa("a", b, corpus.name, cwd=corpus.parent, expect=None if what == "last" else 0); r = vfa("r", scribble(with_, b, (at, 4)))
        check(f"vfa2 recovery: damage in the {what} packet: 't' reports it, 'r' renews it" + (", 'a' asks for that" if what == "last" else ""), t.returncode == 1 and "DAMAGED" in t.stdout
              and (d / f"pk{what}.repaired.vfa").read_bytes() == ref and (what == "first" or (a.returncode and "vfa r" in a.stderr)) and extract_cmp(b, corpus, work)[0], t.stdout[-200:] + a.stderr[-200:])
    few = d / "few.vfa"; (d / "one").write_bytes(b"x" * 99); vfa("c", few, "one", "--format", "vfa2", "--recovery", "5", cwd=d); whole = few.read_bytes(); lay = RC.Layout.plan(whole[-66:], 5); res = []
    for places, front in (([(50 + i * lay.packet, 4) for i in range(lay.packets)], True), ([(0, lay.size - 5)], False)):
        t = vfa("t", scribble(few, few, *places), expect=None); r = vfa("r", few, expect=None); res.append(t.returncode == 1 and "no packet of it is usable" in t.stdout and ("vfa rr" in t.stdout) == ("vfa rr" in r.stderr) == front and "itself is undamaged" in r.stderr)
        if front: vfa("rr", few); res.append(few.read_bytes() == whole)
    check("vfa2 recovery: 't' reports it when every packet is damaged, and 'rr' makes them anew", all(res), str(res) + t.stdout[-200:] + r.stderr[-200:])
    c = d / "rr.vfa"; shutil.copyfile(without, c); r = vfa("rr", c, "10"); same = c.read_bytes() == ref; vfa("rr", c); five = vfa("l", c).stdout; vfa("rr", scribble(with_, c, (len(ref) - len(without.read_bytes()) - 50, 4)), "10"); renewed = c.read_bytes() == ref; vfa("rr", c, "0")
    check("vfa2 recovery: 'rr' adds, changes, renews and removes recovery data", same and renewed and "Recovery data: 5%" in five and c.read_bytes() == without.read_bytes() and not list(d.glob("*.tmp")))
    extra = d / "extra"; extra.mkdir(); (extra / "new.bin").write_bytes(rnd.randbytes(40_000)); c1, c2, c3 = d / "a1.vfa", d / "a2.vfa", d / "a3.vfa"
    shutil.copyfile(with_, c1); shutil.copyfile(with_, c3); shutil.copyfile(without, c2); vfa("a", c1, "new.bin", cwd=extra); vfa("a", c2, "new.bin", "--recovery", "10", cwd=extra); vfa("a", c3, "new.bin", "--recovery", "0", cwd=extra)
    vfa("r", scribble(c1, d / "a1b.vfa", (-9000, 9000)))
    check("vfa2 recovery: append renews it for the whole archive, can add it, and can drop it", c1.read_bytes() == c2.read_bytes() and c1.read_bytes().endswith(c3.read_bytes())
          and c3.read_bytes()[:4] == b"VFA2" and (d / "a1b.repaired.vfa").read_bytes() == c1.read_bytes())
    enc = d / "enc.vfa"; vfa("c", enc, corpus.name, "--format", "vfa2", "--recovery", "10", *pw, cwd=corpus.parent, env=env); eb = enc.read_bytes(); r = vfa("r", scribble(enc, d / "encb.vfa", (-4000, 4000)))
    vfa("a", d / "encb.repaired.vfa", "new.bin", *xpw, cwd=extra, env=env); t = vfa("t", d / "encb.repaired.vfa", *xpw, env=env)
    check("vfa2 recovery: an encrypted archive is repaired without its password, and still appends and tests with it", r.returncode == 0 and t.returncode == 0 and "Recovery data: 10%" in t.stdout, r.stderr[-200:] + t.stdout)
    for nm, argv in (("VFA1", ["c", d / "v1.vfa", corpus.name, "--recovery", "5"]), ("a percentage above 100", ["c", d / "v1.vfa", corpus.name, "--format", "vfa2", "--recovery", "101"])):
        r = vfa(*argv, cwd=corpus.parent, expect=None); check(f"vfa2 recovery: refused for {nm}", r.returncode != 0 and "Traceback" not in r.stderr and not (d / "v1.vfa").exists())

    # 7. inside a self-extractor: packets, manifest, archive
    import pack_sfi as PS
    cookie = struct.pack("!8sIIII64s", PS.PYI_MAGIC, 3088, 100, 50, 313, b"libpython3.13.so"); stub = d / "stub.exe"; stub.write_bytes(b"MZ" + os.urandom(2000) + os.urandom(3000) + cookie)
    src = d / "app"; src.mkdir(); (src / "inner.exe").write_bytes(os.urandom(9000) + PS.PYI_MAGIC + os.urandom(90_000)); pv = d / "app.vfa"; vfa("c", pv, "app", "--format", "vfa2", "--recovery", "10", cwd=d)
    for mode in ("sfi", "sfx"):
        exe = d / f"{mode}.exe"; r = subprocess.run([PY, str(HERE / "pack_sfi.py"), "--stub", str(stub), "--archive", str(pv), "-o", str(exe), *(["--sfx"] if mode == "sfx" else ["--name", "T", "--description", "ends in /VFIM1, or not"])], capture_output=True, text=True)
        b = exe.read_bytes(); cut = d / f"{mode}_cut.exe"; cut.write_bytes(b[:-88 - 66]); r4 = vfa("r", cut, expect=None); whole = d / f"{mode}_cut.repaired.exe"; ok = r.returncode == 0
        if ok:
            with vx.open_container(str(exe)) as c: ok = c.stub_bytes == stub.read_bytes() and c.recovery is not None and (c.manifest or {}).get("name") == (None if mode == "sfx" else "T") and c.verify_digest()
        n = exe.stat().st_size; bx = scribble(exe, d / f"{mode}_b.exe", (n - 88 - 5000, 5000)); r2 = vfa("r", bx, expect=None); out = d / f"{mode}_b.repaired.exe"; x = d / f"{mode}_x"
        r3 = subprocess.run([PY, str(HERE / "sfx_stub.py"), "--from-file", str(out), "-o", str(x)], capture_output=True, text=True)
        check(f"vfa2 recovery: {mode.upper()} keeps it, stubs find program, manifest and archive, and a damaged or cut-off one is repaired", ok and whole.exists() and whole.read_bytes() == b and out.exists() and out.read_bytes() == b
              and r3.returncode == 0 and (x / "app/inner.exe").read_bytes() == (src / "inner.exe").read_bytes() and "does not cover the program" in r2.stdout, r.stderr[-200:] + r2.stderr[-300:] + r3.stderr[-200:])
        # damage that also hits what stands around the archive: the archive is repaired all the same
        with vx.open_container(str(exe)) as c: arc0 = c.arc_start
        def around(tag, *places):
            out = d / f"{mode}_{tag}.repaired.exe"; r = vfa("r", scribble(exe, d / f"{mode}_{tag}.exe", *places), expect=None)
            return r, out.read_bytes() if out.exists() else b""
        r5, o5 = around("end", (n - 100, 100)); r6, o6 = around("cookie", (n - 88, 20)); got = [o5 == b, o6 == b]
        r9, o9 = around("field", (n - 60, 4)); got.append(r9.returncode == 0 and "do not match the program" in r9.stdout and not o9)
        r9, o9 = around("field2", (n - 60, 4), (arc0 + 70, 4)); got.append("do not match the program" in r9.stdout and o9[:-88] == b[:-88]); got.append("do not match" not in vfa("r", exe).stdout)
        short = d / f"{mode}_short.exe"; short.write_bytes(b[:-88]); vfa("r", short); got.append((d / f"{mode}_short.repaired.exe").exists() and (d / f"{mode}_short.repaired.exe").read_bytes() == b)
        if mode == "sfi":                                 # the manifest itself is not covered, and that is said
            r7, o7 = around("settings", (arc0 - 60, 200)); r8, o8 = around("settings2", (arc0 - 8, 8))
            got += [o7[:arc0 - 60] == b[:arc0 - 60] and o7[arc0:] == b[arc0:] and "manifest" in r7.stdout, r8.returncode == 0 and "No damage" in r8.stdout and "manifest" in r8.stdout and not o8]
        check(f"vfa2 recovery: {mode.upper()} with damage to the manifest or to the end of the file, too: the archive is repaired", all(got), f"{got} {r5.stderr[-200:]}{r6.stderr[-200:]}")

# ================================================================ VFA2 M4: vulp-lz + cross-chunk dedup

def t2_lz(work, corpus):
    import vfa2 as V2, vulp_ref as R
    try:
        import _vulp as C
    except ImportError:
        check("vfa2 lz: the _vulp C extension is built", False, "not importable"); return
    cases = codec_cases(corpus); rnd = random.Random(4242)
    a = rnd.randbytes(5 << 20)
    cases["long-range: 5 MiB, 1 MiB other, same 5 MiB again"] = a + rnd.randbytes(1 << 20) + a
    cases["3 MiB of zeros (one huge match)"] = bytes(3 << 20)
    mism = []; n = 0; ratios = {}
    for name, d in cases.items():
        for lvl in (0, 6, 9):
            e = C.lz_encode(d, lvl)
            if e is None: continue
            n += 1
            if C.lz_decode(e, len(d)) != d: mism.append(f"C decode L{lvl} {name}")
            if len(d) <= 300_000 and R.lz_decode(e, len(d)) != d: mism.append(f"reference decode L{lvl} {name}")
            if lvl == 6: ratios[name] = len(e) / max(1, len(d))
    check(f"vfa2 lz: {n} encodings decode byte-identically (C), and with the pure-Python reference where small", not mism, str(mism[:5]))
    lr = ratios.get("long-range: 5 MiB, 1 MiB other, same 5 MiB again", 9)      # 6 of 11 MiB are unique random bytes
    check(f"vfa2 lz: long-range match across a 1 MiB gap found (ratio {lr:.4f}; optimum 6/11 = 0.5455)", lr < 6 / 11 + 0.002)
    check(f"vfa2 lz: 3 MiB of zeros -> {ratios.get('3 MiB of zeros (one huge match)', 9) * 3145728:.0f} bytes",
          ratios.get("3 MiB of zeros (one huge match)", 9) * 3145728 < 200)
    check("vfa2 lz: empty input encodes to an empty payload that decodes", C.lz_encode(b"", 6) == b"" and C.lz_decode(b"", 0) == b""
          and R.lz_decode(b"", 0) == b"")
    cd = [(nm, d[:120_000]) for nm, d in list(cases.items())[:10]]
    check("vfa2 lz: content-defined cut points, C == reference", all(C.cdc(d, 512, 11, 8192) == R.cdc(d, 512, 11, 8192) for _, d in cd))
    # block counts that cannot fit (every match is >= 4 bytes, so nlit + 4*nseq <= raw) are refused up front
    raw = 1 << 20; m = struct.pack("<III", raw, raw // 4, raw)
    refused = []
    for impl in (C, R):
        try: impl.lz_decode(m, raw); refused.append(False)
        except Exception: refused.append(True)
    check("vfa2 lz: a block claiming nlit = raw and nseq = raw/4 is refused by both decoders", all(refused))
    # corrupted vulp-lz payloads: no crash in either decoder, and both agree
    src = cases["corpus/data.csv (64 KiB)"] if "corpus/data.csv (64 KiB)" in cases else cases["random 5000"]
    enc = C.lz_encode(src, 6); stats = {"refused": 0, "identical": 0, "different": 0}; crash = []; disagree = []
    for k in range(3000):
        m, _ = mutate(enc, rnd); size = len(src) if k % 5 else rnd.randrange(len(src) + 2)
        res = []
        for impl in ((C,) if k % 10 else (C, R)):
            try: out = impl.lz_decode(m, size); res.append(out); stats["identical" if out == src else "different"] += 1
            except ValueError: res.append("refused"); stats["refused"] += 1
            except Exception as e: crash.append(f"{impl.__name__}: {e!r}")
        if len(res) == 2 and res[0] != res[1]: disagree.append(k)
    check(f"vfa2 lz: corrupted payloads never crash either decoder {stats}", not crash, str(crash[:3]))
    check("vfa2 lz: C and reference decoders agree on corrupted payloads (accept/refuse and bytes)", not disagree, str(disagree[:5]))
    # a stale extension left over from an older build (API 1: no vulp-lz): refused cleanly, never half-used.
    # vfa.py's own folder (with the real module) comes first on sys.path, so run it through a launcher that puts
    # the stale module in front.
    stale = work / "stale_ext"; stale.mkdir(exist_ok=True)
    (stale / "_vulp.py").write_text("VERSION = 1\nfrom vulp_ref import tans_encode, tans_decode, filter_fwd, filter_inv, cost\n")
    (stale / "launch.py").write_text("import sys, runpy\nsys.path[:0] = [%r, %r]\nsys.argv = sys.argv[1:]\n"
                                     "runpy.run_path(sys.argv[0], run_name='__main__')\n" % (str(stale), str(HERE)))
    def stale_vfa(*argv, cwd=None):
        return subprocess.run([PY, str(stale / "launch.py"), str(HERE / "vfa.py"), *map(str, argv)], capture_output=True, text=True, cwd=cwd)
    src = work / "stale_src"; (src / "z").mkdir(parents=True, exist_ok=True); (src / "z/a.txt").write_bytes(b"stale extension " * 400)
    r = stale_vfa("c", work / "stale_new.vfa", "z", "--format", "vfa2", cwd=src)
    check("vfa2: a stale _vulp extension (API 1) makes 'vfa c' say it is out of date, not crash",
          r.returncode != 0 and "out of date" in (r.stdout + r.stderr) and "Traceback" not in r.stderr, (r.stdout + r.stderr)[-300:])
    # an M4 build (API 2) has every function but the old level 7-9 parser: also out of date
    (stale / "_vulp.py").write_text("from vulp_ref import *\nVERSION = 2\ndef lz_encode(data, level=6): raise AssertionError('stale encoder used')\n")
    r = stale_vfa("c", work / "stale_new2.vfa", "z", "--format", "vfa2", "--level", "9", cwd=src)
    check("vfa2: an M4-era _vulp extension (API 2) is out of date too: 'vfa c' says so instead of using its old parser",
          r.returncode != 0 and "out of date" in (r.stdout + r.stderr) and "stale encoder used" not in (r.stdout + r.stderr),
          (r.stdout + r.stderr)[-300:])
    (stale / "_vulp.py").write_text("VERSION = 1\nfrom vulp_ref import tans_encode, tans_decode, filter_fwd, filter_inv, cost\n")
    lzarc = build2(work / "stale_lz.vfa", [("z/a.txt", b"stale extension " * 400)], coder=3, filt=(0, b""))
    out = work / "stale_out"; shutil.rmtree(out, ignore_errors=True)
    r = stale_vfa("x", lzarc, "-o", out)
    check("vfa2: with a stale extension, vulp-lz archives still extract (pure-Python fallback, with a warning)",
          r.returncode == 0 and (out / "z/a.txt").read_bytes() == b"stale extension " * 400 and "out of date" in r.stdout + r.stderr,
          (r.stdout + r.stderr)[-300:])
    # an older reader (M3: no vulp-lz) names what it lacks
    p = build2(work / "r_lz.vfa", [("z/a.txt", b"vulp-lz " * 2000)], coder=3, filt=(0, b""))
    saved = (V2.CODERS.pop(3), dict(V2.RESERVED_CODERS)); V2.RESERVED_CODERS[3] = "vulp-lz (M4)"
    try:
        try: open_extract(p, work / "r_lz_out"); check("vfa2 refuse: a reader without vulp-lz names it", False, "accepted")
        except vx.VFAError as e: check("vfa2 refuse: a reader without vulp-lz names it (simulated M3 reader)", "coder id 3 (vulp-lz" in str(e), str(e))
    finally:
        V2.CODERS[3] = saved[0]; V2.RESERVED_CODERS.clear(); V2.RESERVED_CODERS.update(saved[1])

# ================================================================ VFA2 M5: vulp-cm (context mixing)

def t2_cm(work, corpus, quick):
    import vfa2 as V2, vulp_ref as R
    try:
        import _vulp as C
    except ImportError:
        check("vfa2 cm: the _vulp C extension is built", False, "not importable"); return
    rnd = random.Random(5150)
    cases = codec_cases(corpus)
    # 1. C == pure-Python reference, bit for bit (the reference is ~3 KB/s, so small inputs and the smallest tables)
    small = {"empty": b"", "one byte": b"Z", "text": b"the quick brown fox jumps over the lazy dog\n" * 40,
             "random 1500": rnd.randbytes(1500), "two symbols": bytes(rnd.choice(b"ab") for _ in range(2500)),
             "lines + columns": b"".join(b"%5d | %-12s | %08x\n" % (i, b"row%d" % (i * 7 % 13), i * i) for i in range(120))}
    for nm, d in list(cases.items())[:4 if quick else 8]: small[nm[:40]] = d[:3000]
    mism = []
    for nm, d in small.items():
        for bits in ((16,) if quick else (16, 17)):
            e = C.cm_encode(d, bits); r = R.cm_encode(d, bits)
            if e != r: mism.append(f"encode {nm} bits {bits}: C {len(e or b'')} B vs reference {len(r or b'')} B")
            elif e is not None and R.cm_decode(e, len(d), bits) != d: mism.append(f"reference decode {nm}")
    check(f"vfa2 cm: C encoder == pure-Python reference bit for bit, and the reference decodes it ({len(small)} inputs)",
          not mism, str(mism[:4]))
    # 2. C round trips at the real table sizes, on everything the codec tests use
    bad = []; n = 0; ratio = {}
    for nm, d in cases.items():
        d = d[:262144]
        for bits in ((22,) if quick else (16, 22)):
            e = C.cm_encode(d, bits)
            if e is None: continue
            n += 1
            if C.cm_decode(e, len(d), bits) != d: bad.append(f"{nm} bits {bits}")
            if bits == 22: ratio[nm] = (len(e), len(C.lz_encode(d, 9) or d))
    check(f"vfa2 cm: {n} encodings decode byte-identically (C)", not bad, str(bad[:4]))
    text = [k for k in ratio if "csv" in k or "text" in k or "json" in k or ".py" in k]
    beats = [k for k in text if ratio[k][0] < ratio[k][1]]
    check(f"vfa2 cm: smaller than vulp-lz -9 on the text-like inputs ({len(beats)}/{len(text)}: "
          + ", ".join(f"{k[:18]} {ratio[k][0]}<{ratio[k][1]}" for k in text[:3]) + ")", text and len(beats) == len(text), str(ratio)[:300])
    # 3. strict decoding: the payload must be used up exactly; bad sizes refused; corrupt data never crashes, C and
    #    the reference agree on what they accept and what they return
    src = cases["random 5000"][:400] + b"context mixing " * 40
    enc = C.cm_encode(src, 16)
    strict = []
    for what, payload, size, bits in (("truncated by 1", enc[:-1], len(src), 16), ("one trailing byte", enc + b"\0", len(src), 16),
                                      ("empty payload", b"", len(src), 16), ("3 bytes", enc[:3], 0, 16),
                                      ("table bits 15", enc, len(src), 15), ("table bits 25", enc, len(src), 25)):
        for impl in (C, R):
            try: impl.cm_decode(payload, size, bits); strict.append(f"{impl.__name__} accepted {what}")
            except ValueError: pass
    check("vfa2 cm: truncated, padded and empty payloads and table bits outside 16..24 are refused (C and reference)", not strict, str(strict))
    crash = []; disagree = []; stats = {"refused": 0, "identical": 0, "different": 0}
    for k in range(60 if quick else 200):
        m, _ = mutate(enc, rnd); size = len(src) if k % 4 else rnd.randrange(len(src) + 2)
        res = []
        for impl in ((C, R) if k % 5 == 0 else (C,)):
            try: out = impl.cm_decode(m, size, 16); res.append(out); stats["identical" if out == src else "different"] += 1
            except ValueError: res.append("refused"); stats["refused"] += 1
            except Exception as e: crash.append(f"{impl.__name__}: {e!r}")
        if len(res) == 2 and res[0] != res[1]: disagree.append(k)
    check(f"vfa2 cm: corrupted payloads never crash either decoder {stats}", not crash, str(crash[:3]))
    check("vfa2 cm: C and reference decoders agree on corrupted payloads (accept/refuse and bytes)", not disagree, str(disagree[:5]))
    # 4. the archive: --method cm keeps vulp-cm only where it beats vulp-lz, stores what neither shrinks, round-trips
    src_dir = work / "cm_src"; shutil.rmtree(src_dir, ignore_errors=True); (src_dir / "m").mkdir(parents=True)
    (src_dir / "m/text.txt").write_bytes(b"".join(b"line %d: the archive keeps context mixing where it wins\n" % (i * 37 % 1000)
                                                  for i in range(4000)))
    (src_dir / "m/noise.bin").write_bytes(rnd.randbytes(300_000))
    (src_dir / "m/code.py").write_bytes((HERE / "vfa2.py").read_bytes())
    arc = work / "cm.vfa"
    r = vfa("c", arc, "m", "--format", "vfa2", "--method", "cm", "--chunk-exp", "18", cwd=src_dir)
    if check("vfa2 cm: 'vfa c --method cm' creates an archive", r.returncode == 0, r.stderr[-300:]):
        with vx.open_container(str(arc)) as c:
            c.unlock(None); rt = c.routing() or []
            coders = {ch[3] for ch in c.chunks}
            check(f"vfa2 cm: text/code chunks use vulp-cm, noise is stored (coders {sorted(coders)})",
                  V2.CODER_CM in coders and 0 in coders and all("vulp-cm" in x.get("why", "") for x in rt), str(rt)[:400])
            # every chunk that kept vulp-cm saved at least CM_MIN_GAIN_PCT % over vulp-lz (sizes from the ROUTING record)
            short = []
            for x in rt:
                m = re.search(r"vulp-cm (\d+) B, vulp-lz (\d+|no gain) B: kept vulp-cm", x.get("why", ""))
                if m and m.group(2) != "no gain" and int(m.group(1)) * 100 > int(m.group(2)) * (100 - V2.CM_MIN_GAIN_PCT):
                    short.append(x.get("why"))
            check(f"vfa2 cm: vulp-cm is kept only where it saves >= {V2.CM_MIN_GAIN_PCT}% over vulp-lz", not short, str(short[:2]))
        check("vfa2 cm: 'vfa t' passes", vfa("t", arc).returncode == 0)
        ok, why = extract_cmp(arc, src_dir / "m", work)
        check("vfa2 cm: archive extracts byte-identically", ok, why)
        arc2 = work / "cm2.vfa"; vfa("c", arc2, "m", "--format", "vfa2", "--method", "cm", "--chunk-exp", "18", cwd=src_dir)
        check("vfa2 cm: same input -> byte-identical archive", arc.read_bytes() == arc2.read_bytes())
    # 5. without the C extension a CM archive still opens (pure-Python reference; slow, so a small one)
    p = build2(work / "cm_ref.vfa", [("z/a.txt", b"pure python fallback " * 120)], coder=V2.CODER_CM, filt=(0, b""), level=1)
    with vx.open_container(str(p)) as c: c.unlock(None); used = {ch[3] for ch in c.chunks}
    saved = V2._native; V2._native = R
    try:
        out = work / "cm_ref_out"; shutil.rmtree(out, ignore_errors=True); open_extract(p, out)
        check("vfa2 cm: the pure-Python reference decoder extracts a C-encoded vulp-cm archive",
              used == {V2.CODER_CM} and (out / "z/a.txt").read_bytes() == b"pure python fallback " * 120, str(used))
    finally: V2._native = saved
    # 6. readers refuse what they do not know, by name: an M4 reader (no coder 2), and a future CM model
    saved = (V2.CODERS.pop(2), dict(V2.RESERVED_CODERS)); V2.RESERVED_CODERS[2] = "vulp-cm (M5)"
    try:
        try: open_extract(p, work / "cm_m4_out"); check("vfa2 refuse: a reader without vulp-cm names it", False, "accepted")
        except vx.VFAError as e: check("vfa2 refuse: a reader without vulp-cm names it (simulated M4 reader)", "coder id 2 (vulp-cm" in str(e), str(e))
    finally:
        V2.CODERS[2] = saved[0]; V2.RESERVED_CODERS.clear(); V2.RESERVED_CODERS.update(saved[1])
    for params, what in ((bytes((2, 16)), "model 2"), (bytes((1, 30)), "table bits 30"), (bytes((1,)), "1 byte")):
        try: V2._cm_decode(params, b"\0" * 8, 4); check(f"vfa2 cm: params {what} refused", False, "accepted")
        except vx.VFAError as e: check(f"vfa2 cm: params {what} refused with a reason ({str(e)[:60]})", True)
    # 7. a stale extension without vulp-cm (API 3) is out of date for 'vfa c --method cm'
    stale = work / "stale_cm"; stale.mkdir(exist_ok=True)
    (stale / "_vulp.py").write_text("from vulp_ref import *\nVERSION = 3\n")
    (stale / "launch.py").write_text("import sys, runpy\nsys.path[:0] = [%r, %r]\nsys.argv = sys.argv[1:]\n"
                                     "runpy.run_path(sys.argv[0], run_name='__main__')\n" % (str(stale), str(HERE)))
    r = subprocess.run([PY, str(stale / "launch.py"), str(HERE / "vfa.py"), "c", str(work / "stale_cm.vfa"), "m/text.txt",
                        "--format", "vfa2", "--method", "cm"], capture_output=True, text=True, cwd=src_dir)
    check("vfa2: an M4.1-era _vulp extension (API 3) makes 'vfa c --method cm' say it is out of date",
          r.returncode != 0 and "out of date" in (r.stdout + r.stderr) and "Traceback" not in r.stderr, (r.stdout + r.stderr)[-300:])

# ================================================================ VFA2: vulp-obj (Wavefront OBJ meshes)

def obj_text(n, fmt="%.6f", quads=False, form="v/t/n", seed=1, colour=False, crlf=False, rel=False):
    """An OBJ file made here: a bumpy cube-sphere of 6 n x n sides. fmt: how numbers are written: a % format, or a function."""
    rnd = random.Random(seed); num = fmt if callable(fmt) else lambda x: fmt % x
    f32 = lambda x: struct.unpack("<f", struct.pack("<f", x))[0]
    verts = {}; pos = []; faces = []; uvs = {}; uvl = []
    def corner(p):
        if p not in verts:
            l = sum(x * x for x in p) ** 0.5; r = 50 + rnd.random(); verts[p] = len(pos); pos.append([f32(x * r / l) for x in p])
        return verts[p]
    for ax in range(3):
        for side in (-n, n):
            for u in range(-n, n, 2):
                for v in range(-n, n, 2):
                    q = []
                    for a, b in ((u, v), (u + 2, v), (u + 2, v + 2), (u, v + 2)):
                        p = [0] * 3; p[ax] = side; p[(ax + 1) % 3] = a; p[(ax + 2) % 3] = b; t = (ax, side, a, b)
                        if t not in uvs: uvs[t] = len(uvl); uvl.append((f32((a + n) / (2 * n)), f32((b + n) / (2 * n))))
                        q.append((corner(tuple(p)), uvs[t]))
                    if side < 0: q.reverse()
                    faces += [q] if quads else [[q[0], q[1], q[2]], [q[0], q[2], q[3]]]
    nrm = [[0.0] * 3 for _ in pos]
    for f in faces:
        a, b, c = (pos[f[i][0]] for i in range(3)); e = [b[i] - a[i] for i in range(3)]; g = [c[i] - a[i] for i in range(3)]
        m = [e[1] * g[2] - e[2] * g[1], e[2] * g[0] - e[0] * g[2], e[0] * g[1] - e[1] * g[0]]; l = sum(x * x for x in m) ** 0.5 or 1
        for v, _ in f: nrm[v] = [x + y / l for x, y in zip(nrm[v], m)]
    out = ["# made by test_vfa.py", "mtllib a.mtl", "o ball"]
    out += ["v " + " ".join(num(x) for x in p) + (" 0.5 0.25 1" if colour else "") for p in pos]
    if "t" in form: out += ["vt " + " ".join(num(x) for x in p) for p in uvl]
    if "n" in form:
        for v in nrm: l = sum(x * x for x in v) ** 0.5 or 1; out.append("vn " + " ".join(num(f32(x / l)) for x in v))
    ix = (lambda i, m: i - m) if rel else (lambda i, m: i + 1)
    for i, f in enumerate(faces):
        if i % 200 == 0: out += [f"usemtl m{i % 3}", "s off"]
        out.append("f " + " ".join(form.replace("v", str(ix(v, len(pos)))).replace("t", str(ix(t, len(uvl)))).replace("n", str(ix(v, len(pos)))) for v, t in f))
    return ("\r\n" if crlf else "\n").join(out + [""]).encode()

def obj_payload(formats, templates, exceptions, n):
    """A vulp-obj payload by hand: one line per template, all new, and every number an exception. The reference decoder runs
    backwards: it is told each decision, and the bytes it would read are written down."""
    import vulp_ref as R
    class Out(bytearray):
        def __len__(self): return 1 << 30
        def __getitem__(self, i):
            if isinstance(i, slice) or i < 30: return head[i]
            out.append(z.x2 >> 24); return 0
    class W(R._OBJ):
        plan = (); texts = None
        def bit(self, nc, ms):
            b = self.plan.pop(0) if self.plan else int(ms == 2900)      # 2900: is this number an exception?
            self.x = self.x1 if b else self.x2; return super().bit(nc, ms)
        def num(self, id, a, b, c):
            v = self.val; nb = v.bit_length(); self.plan = [nb >> i & 1 for i in range(5, -1, -1)] + ([0] + [v >> i & 1 for i in range(nb - 2, -1, -1)] if nb else [])
            return super().num(id, a, b, c)
        def text(self, kind):
            s = self.texts.pop(0); self.val = len(s); get = self.num
            def num(*a): r = get(*a); self.plan = [c >> i & 1 for c in s for i in range(7, -1, -1)]; return r
            self.num = num
            try: return super().text(kind)
            finally: del self.num; self.val = len(self.tpl) + 1
    head = struct.pack("<IBB", len(templates), 0, 0) + formats + bytes(4); out = bytearray(); z = W(head, n); z.p = Out(); z.val = 0; z.texts = [*templates, *exceptions]
    try: z.run()
    except ValueError: pass                               # it refuses what it has just written
    return head[:26] + bytes(out) + z.x1.to_bytes(4, "big")

def _try(f, *a):
    try: return f(*a)
    except ValueError: return None

def t2_obj(work, quick):
    import vfa2 as V2, vulp_ref as R
    try: import _vulp as C
    except ImportError:
        check("vfa2 obj: the _vulp C extension is built", False, "not importable"); return
    rnd = random.Random(77); f32 = lambda x: struct.unpack("<f", struct.pack("<f", x))[0]
    g9 = lambda x: "%.9g" % x; strip = lambda x: ("%.5f" % x).rstrip("0").rstrip("."); n = 4 if quick else 6
    small = obj_text(n)
    # 1. every number format and line form: the C decoder and the reference both give the file back
    cases = {"6 decimals": small, "quads, CRLF": obj_text(n, quads=True, crlf=True), "%g": obj_text(n, "%g"), "%.9g": obj_text(n, g9), "f64 repr": obj_text(n, repr),
             "%.17g": obj_text(n, "%.17g"), "decimals without zeros": obj_text(n, strip), "4 decimals and 2 zeros": obj_text(n, lambda x: "%.4f00" % x), "whole numbers": obj_text(n, "%.0f"),
             "v": obj_text(n, form="v"), "v/": obj_text(n, form="v/"), "v/t": obj_text(n, form="v/t"), "v//n": obj_text(n, form="v//n"),
             "colours": obj_text(n, colour=True), "counted back": obj_text(n, rel=True), "counted back, quads": obj_text(n, rel=True, quads=True, form="v//n"),
             "faces first": b"\n".join(sorted(small.split(b"\n"), key=lambda l: l[:1] != b"v")[::-1]), "no last newline": small[:-1],
             "polygons": b"".join(b"v %d %d 0\n" % (i * i % 97, i) for i in range(300)) + b"f " + b" ".join(b"%d" % (i + 1) for i in range(255)) + b"\nf 1 2 3 4 5 6 7\n" * 9,
             "256 corners": b"v 1 2 3\n" * 300 + b"f " + b" ".join(b"%d" % (i + 1) for i in range(256)) + b"\n",
             "equal vertices": b"v 1.5 2 3\nv 1.5 2 3\nv 0 2 3\nv 9 1 1\n" * 40 + b"f 1 3 4\nf 2 4 3\nf 6 7 8\nf 5 4 8\n" * 9, "line elements": b"v 0.5 1 2\n" * 90 + b"".join(b"l %d %d\n" % (i, i + 1) for i in range(1, 90)) + b"l -1 -2\n",
             "exponents, signs, odd zeros": b"v 1e5 -0 +3\nv -0.0 .5 5.\nv 00.5 0x1 nan\nv 1.0 2.0 -0.000000\nvn 1e-9 0 1\nvn 1e-9 0 1\n" * 30 + b"f 1//1 2//2 3//3\n" * 5,
             "huge and tiny": b"v 99999999999999999999999 0.00000000000000000000001 340282346638528859811704183484516925440\nv 999999999999999999 0.000000000000000001 1\n" * 40,
             "faces that name nothing": b"v 1 2 3\nf 1 2 3\nf 0 1 1\nf -1 -2 -9\nf 1 -1 1\nf 4294967297 1 1\n" * 30, "mixed rows": b"v 1 2 3\nv 1 2 3 4\nv 1 2\nvt 1\nvt 1 2\nvn 1 2\nf 1\nf 1/1 1 1/1/1\nf\nv\n" * 20,
             "299 open edges at one vertex": b"v 1 2 3\n" * 9 + b"".join(b"v 0 %d %d\n" % (i, i * i % 31) for i in range(600)) + b"".join(b"f 1 %d %d\n" % (i, i + 1) for i in range(10, 600, 2)),
             "not a model": b"The quick brown fox.\n" * 90, "one long line": b"abc " * 5000, "blank lines": b"\n" * 5000, "binary": bytes(x for x in rnd.randbytes(5000) if x not in (1, 2)), "one byte": b"v", "empty": b""}
    mism = []
    for nm, d in cases.items():
        e = C.obj_encode(d)
        if e is None: mism.append(f"{nm}: refused"); continue
        if C.obj_decode(e, len(d)) != d: mism.append(f"{nm}: C")
        try:
            if R.obj_decode(e, len(d)) != d: mism.append(f"{nm}: reference")
        except ValueError as ex: mism.append(f"{nm}: reference: {ex}")
    check(f"vfa2 obj: C and the pure-Python reference decode {len(cases)} kinds of file exactly (number formats, face forms, polygons, nonsense, ...)", not mism, str(mism[:6]))
    check("vfa2 obj: files with bytes 1 and 2, which mark numbers, are left to the other coders", C.obj_encode(b"v 1 2 3\n\x01") is None and C.obj_encode(b"\x02" + small) is None)
    big = obj_text(24 if quick else 40, seed=5); e = C.obj_encode(big); lz = len(C.lz_encode(big, 9))
    check(f"vfa2 obj: less than half of vulp-lz -9 on a {len(big):,}-byte mesh ({len(e):,} B vs {lz:,} B)", len(e) * 2 < lz and C.obj_decode(e, len(big)) == big)
    # 2. damaged payloads: both decoders accept and refuse the same ones, with the same bytes
    enc = C.obj_encode(small); strict = []
    for a, what in (((enc[:-1], len(small)), "truncated"), ((enc + b"\0", len(small)), "padded"), ((enc, len(small) - 1), "size - 1"), ((enc, len(small) + 1), "size + 1"),
                    ((b"", 0), "empty"), ((enc[:29], len(small)), "header only"), ((enc, (1 << 28) + 1), "2^28 + 1 bytes")):
        for impl in (C, R):
            try: impl.obj_decode(*a); strict.append(f"{impl.__name__} accepted {what}")
            except ValueError: pass
    check("vfa2 obj: truncated and padded payloads and wrong sizes are refused (C and reference)", not strict, str(strict))
    crash = []; disagree = []; stats = {"refused": 0, "identical": 0, "different": 0}
    tiny = [obj_text(2), obj_text(2, g9, form="v//n"), obj_text(2, strip, colour=True, rel=True), cases["equal vertices"], cases["exponents, signs, odd zeros"], cases["line elements"]]
    tiny = [(d, C.obj_encode(d)) for d in tiny]
    for it in range(150 if quick else 900):
        d, e = tiny[it % len(tiny)]; m, how = mutate(e, rnd) if it % 3 else (bytes((*e[:it % 26], rnd.randrange(8), *e[it % 26 + 1:])), "header"); res = []
        size = len(d) if it % 5 else rnd.randrange(2 * len(d))
        for impl in (C, R):
            try: out = impl.obj_decode(m, size); res.append(out); stats["identical" if out == d else "different"] += 1
            except ValueError: res.append(None); stats["refused"] += 1
            except Exception as ex: crash.append((impl.__name__, how, repr(ex))); res.append(None)
        if res[0] != res[1]: disagree.append((it, how))
    check(f"vfa2 obj: corrupted payloads never crash either decoder {stats}", not crash, str(crash[:3]))
    check("vfa2 obj: C and reference decoders agree on corrupted payloads (accept/refuse and bytes)", not disagree, str(disagree[:5]))
    # payloads no encoder writes, which would take far more memory than their size allows
    T3 = b"v \1 \1 \1\n"; fmt = bytes((0, 0, 0, 0, 3)) + bytes((0, 0, 0, 0, 0)) + bytes((0, 0, 0, 0, 3)) + bytes(5); exc = b"12345678901234567890"
    made = {"good": (obj_payload(fmt, [T3], [exc] * 3, 65), 65), "numbers that touch": (obj_payload(fmt, [b"v \1\1\1\n"], [exc] * 3, 63), 63),
            "more text than the file holds": (obj_payload(fmt, [T3], [exc] * 3, 40), 40)}
    got = {nm: [_try(impl.obj_decode, *a) for impl in (C, R)] for nm, a in made.items()}
    check("vfa2 obj: numbers with nothing between them, and more text than fits, are refused (C and reference)",
          got == {"good": [b"v " + b" ".join([exc] * 3) + b"\n"] * 2, "numbers that touch": [None] * 2, "more text than the file holds": [None] * 2}, str(got))
    if sys.platform != "linux": skip("vfa2 obj: memory for a file of short lines that are all different", "measured on Linux only")
    else:                                                 # every line is its own template
        code = ("import itertools, _vulp as C\n"
                "d = bytearray()\nfor t in itertools.islice(itertools.product(range(35, 105), repeat=3), 300000): d += b'%c%c%c\\n' % t\n"
                "rss = lambda: next(int(l.split()[1]) * 1024 for l in open('/proc/self/status') if l.startswith('VmHWM'))\n"
                "a = rss(); e = C.obj_encode(d); assert C.obj_decode(e, len(d)) == d; print(len(d), rss() - a)")
        r = subprocess.run([sys.executable, "-c", code], cwd=HERE, capture_output=True, text=True); size, used = map(int, r.stdout.split()) if r.returncode == 0 else (1, 1 << 40)
        check(f"vfa2 obj: short lines that are all different take at most 14 bytes of memory each, besides 6 MiB ({used / size:.1f} in all)", used <= 14 * size + (6 << 20), r.stderr[-300:])
    # lines made to have one hash value in the encoder's table of templates (each pair of 3 letters leaves it the same)
    p = b':P+FS9*Y7GJ(;hSh/B9mNpeo/^0Z1JP/Gc2pKIRuiw-MmOB^GR=K=c9)-qIP;u1GTm(R)d=Se;OgDd'
    p = [(p[i:i + 3], p[i + 3:i + 6]) for i in range(0, len(p), 6)]; lines = [b"".join(x) for x in itertools.product(*p)]
    check("vfa2 obj: a file made to slow down the encoder's search is left to the other coders", C.obj_encode(b"\n".join(lines)) is None and C.obj_encode(b"\n".join(lines[:2000])) is not None)
    # 3. the archive: who gets vulp-obj, every mode round-trips, same bytes for any thread count
    top = work / "obj_src"; shutil.rmtree(top, ignore_errors=True); d = top / "m"; d.mkdir(parents=True)
    big = obj_text(12, seed=5); mid = obj_text(4, seed=6, form="v//n"); assert len(big) > 60_000 and 4096 < len(mid) < 1 << 14
    files = {"a_ball.obj": big, "b_note.txt": b"not a mesh\n" * 900, "c_copy.obj": big, "d_dec.OBJ": obj_text(12, strip, seed=9), "e_mid.obj": mid,
             "f_coff.obj": b"\x64\x86\x02\0" + obj_text(10, "%.5f", seed=7), "g_late.obj": big[:9000] + b"\x01" + big[9000:], "h_mesh.txt": obj_text(11, "%.4f", seed=8), "i_tiny.obj": big[:900], "k_empty.obj": b""}
    for nm, b in files.items(): (d / nm).write_bytes(b)
    def coder_of(arc):
        with vx.open_container(str(arc)) as c:
            c.unlock(None); return {e["path"].split("/")[-1]: {c.chunks[x[0]][3] for x in e["extents"]} for e in c.entries}, len(c.chunks)
    S = V2.CODER_OBJ; want = {"a_ball.obj", "c_copy.obj", "d_dec.OBJ", "e_mid.obj"}
    for label, flags, names in (("--method cm", ["--method", "cm"], want), ("--obj on", ["--obj", "on"], want), ("--obj on --solid", ["--obj", "on", "--solid"], want - {"e_mid.obj"}),
                                ("--obj on, 16 KiB chunks", ["--obj", "on", "--chunk-exp", "14"], {"e_mid.obj"}), ("--obj on --no-dedup", ["--obj", "on", "--no-dedup"], want),
                                ("--obj on --filter none", ["--obj", "on", "--filter", "none"], want),
                                ("default", [], set()), ("--method cm --obj off", ["--method", "cm", "--obj", "off"], set())):
        arc = work / "obj.vfa"; r = vfa("c", arc, "m", "--format", "vfa2", "--threads", "1", *flags, cwd=top)
        if not check(f"vfa2 obj: 'vfa c {label}' creates an archive", r.returncode == 0, r.stderr[-300:]): continue
        by, _ = coder_of(arc)
        check(f"vfa2 obj: {label}: vulp-obj is used for {len(names)} of the files", {k for k, v in by.items() if v == {S}} == names and {k for k, v in by.items() if S in v} == names, str(by))
        ok, why = extract_cmp(arc, d, work); check(f"vfa2 obj: {label}: 'vfa t' passes, extracts byte-identically", ok and vfa("t", arc).returncode == 0, why)
        if names:
            arc2 = work / "obj2.vfa"; vfa("c", arc2, "m", "--format", "vfa2", "--threads", "4", *flags, cwd=top)
            check(f"vfa2 obj: {label}: 4 threads write the same bytes", arc.read_bytes() == arc2.read_bytes())
    p = build2(work / "obj_enc.vfa", [("z/a.obj", big)], coder=V2.CODER_LZ, filt=None, obj=True, password=b"pw", kdf=(1, 8192, 1))
    with vx.open_container(str(p)) as c:
        c.unlock("pw"); check("vfa2 obj: encrypted archive", [x[3] for x in c.chunks] == [S] and b"".join(bytes(x) for x in c.iter_entry(next(e for e in c.entries if e["size"]))) == big)
    noise = b"v 0.5 0.5 0.5\n" + b"".join(b"%x\n" % rnd.getrandbits(4000) for _ in range(20))
    p = build2(work / "obj_no.vfa", [("z/a.obj", noise)], coder=V2.CODER_LZ, filt=None, obj=True); by, _ = coder_of(p)
    check("vfa2 obj: an .obj file that vulp-obj does not help goes to the ordinary coder", by["a.obj"] == {V2.CODER_LZ}, str(by))
    # a file that is cut short or grows between the size check and the read loses nothing
    class Odd(io.BytesIO):
        def __init__(self, b, size): super().__init__(b); self.size = size
        def seek(self, o, w=0): return self.size if w == 2 else super().seek(o, w)
    bad = []
    for real, claimed in ((big[:-777], len(big)), (big[:30], len(big)), (big + b"# more\n" * 5000, len(big)), (b"", len(big))):
        with open(work / "obj_odd.vfa", "wb") as f:
            w = V2.Writer2(f, coder=V2.CODER_LZ, filt=None, obj=True, chunk_size=1 << 18); w.add_file("z.obj", 0o644, 0, Odd(real, claimed)); w.close()
        with vx.open_container(str(work / "obj_odd.vfa")) as c:
            c.unlock(None)
            if b"".join(bytes(x) for x in c.iter_entry(c.entries[0])) != real: bad.append((len(real), claimed))
    check("vfa2 obj: a file that shrinks or grows while being read is stored as read", not bad, str(bad))
    # damaged archives with vulp-obj chunks: refused with a VFAError, or the damage did not matter
    src3 = {"z/a.obj": mid, "z/b.txt": b"hello " * 300}; res = {"refused": 0, "identical": 0}; bad = []
    p = build2(work / "obj_dmg.vfa", list(src3.items()), coder=V2.CODER_LZ, filt=None, obj=True); arc_b = p.read_bytes(); q = work / "obj_dmg2.vfa"
    for k in range(200 if quick else 1500):
        m, how = mutate(arc_b, rnd); q.write_bytes(m)
        try:
            with vx.open_container(str(q)) as c:
                c.unlock(None); same = all(b"".join(bytes(x) for x in c.iter_entry(e)) == src3[e["path"]] for e in c.entries if e["entry_type"] == vx.ET_FILE)
            res["identical"] += same
            if not same: bad.append((how, "wrong output"))
        except vx.VFAError: res["refused"] += 1
        except Exception as ex: bad.append((how, repr(ex)))
    check(f"vfa2 obj: damaged archives are refused cleanly, never wrong {res}", not bad and res["refused"], str(bad[:4]))
    # the worker count allows for a large OBJ file, but only when there is one that vulp-obj would take
    import vfa as V
    larges = [work / "obj_large.obj", work / "obj_huge.obj"]
    for f, size in zip(larges, (40 << 20, 65 << 20)):
        with open(f, "wb") as fh: fh.write(b"# a large model\n" * 300); fh.truncate(size)
    a = V.build_argparser().parse_args(["c", "x.vfa", "y", "--format", "vfa2", "--obj", "on", "--threads", "8", "--max-ram-mib", "1600"])
    n1, n2, n3 = (V._v2_workers(a, list(V.iter_tree([str(x)])), V2.CODER_LZ, 1 << 26) for x in (*larges, d / "a_ball.obj"))
    for f in larges: f.unlink()
    check("vfa2 obj: the memory budget covers the largest OBJ file a chunk can hold", n1 < n2 == n3 and n1 * ((128 << 20) + V2.obj_model_bytes(40 << 20)) <= 1600 << 20, f"{n1}, {n2}, {n3} workers")
    # 4. appending, the pure-Python fallback, and refusals by name
    plain = work / "obj_app.vfa"; vfa("c", plain, "m/b_note.txt", "--format", "vfa2", cwd=top); vfa("a", plain, "m/d_dec.OBJ", "--obj", "on", cwd=top)
    by, _ = coder_of(plain); check("vfa2 obj: 'vfa a --obj on' appends an OBJ chunk to an ordinary archive", by["d_dec.OBJ"] == {S} and by["b_note.txt"] == {V2.CODER_LZ}, str(by))
    p = build2(work / "obj_ref.vfa", [("z/a.obj", mid)], coder=V2.CODER_LZ, filt=None, obj=True)
    by, _ = coder_of(p); saved = V2._native; V2._native = R
    try:
        out = work / "obj_ref_out"; shutil.rmtree(out, ignore_errors=True); open_extract(p, out)
        check("vfa2 obj: the pure-Python reference extracts a C-encoded archive", by["a.obj"] == {S} and (out / "z/a.obj").read_bytes() == mid, str(by))
    finally: V2._native = saved
    saved = V2.CODERS.pop(S)
    try:
        try: open_extract(p, work / "obj_old_out"); check("vfa2 refuse: a reader without vulp-obj names the coder", False, "accepted")
        except vx.VFAError as ex: check("vfa2 refuse: a reader without vulp-obj names the coder", "coder id 5" in str(ex), str(ex))
    finally: V2.CODERS[S] = saved
    for params, what in ((b"", "0 bytes"), (b"\x02", "model 2"), (b"\x01\0", "2 bytes")):
        try: V2._obj_decode(params, b"\0" * 30, 4); check(f"vfa2 obj: params {what} refused", False, "accepted")
        except vx.VFAError as ex: check(f"vfa2 obj: params {what} refused with a reason ({str(ex)[:60]})", "parameters" in str(ex) or "model" in str(ex), str(ex))
    for argv, why in ((["--format", "vfa2", "--method", "tans", "--obj", "on"], "--obj on needs"), (["--format", "vfa1", "--obj", "on"], "--format vfa2 only")):
        r = vfa("c", work / "obj_no.vfa", "m/b_note.txt", *argv, cwd=top, expect=None)
        check(f"vfa2 obj: '{' '.join(argv)}' is refused", r.returncode != 0 and why in r.stderr + r.stdout, r.stderr[-200:])

# ================================================================ VFA2: vulp-3mf (3MF models: XML meshes in a ZIP)

ZIP_METHODS = [*range(0x01, 0x0a), *range(0x11, 0x1a), *range(0x22, 0x2b)]

def deflated(data, method):
    """data as the reference implementation deflates it, without knowing the size beforehand"""
    import vulp_ref as R
    z = R._Deflate(bytes(data), method); return z.miniz() if method >> 4 == 2 else z.zlib()

def c_deflated(C, data, method):
    """The same from the C extension, which must be told the size: zlib knows it for zlib's methods; else the reference does"""
    import zlib
    if method >> 4 < 2:
        z = zlib.compressobj(method & 15, zlib.DEFLATED, -15, 8 + (method >> 4)); n = len(z.compress(data) + z.flush())
        try: return C.deflate(data, method, n)
        except ValueError: pass                           # Python was built with some other zlib
    return C.deflate(data, method, len(deflated(data, method)))

def xml_text(n, fmt="%.6f", eol="\n", meshes=1, attrs="", seed=1):
    """A 3MF model part made here from obj_text's mesh."""
    out = ['<?xml version="1.0" encoding="UTF-8"?>', '<model unit="millimeter" xml:lang="en-US">', " <resources>"]
    for k in range(meshes):
        lines = [l.split() for l in obj_text(n, fmt, form="v", seed=seed + k).decode().splitlines()]
        out += [f'  <object id="{k + 1}" type="model">', "   <mesh>", "    <vertices>"]
        out += ['     <vertex x="%s" y="%s" z="%s"/>' % tuple(l[1:4]) for l in lines if l and l[0] == "v"]
        out += ["    </vertices>", "    <triangles>"]
        out += ['     <triangle v1="%d" v2="%d" v3="%d"%s/>' % (*(int(i) - 1 for i in l[1:4]), attrs) for l in lines if l and l[0] == "f"]
        out += ["    </triangles>", "   </mesh>", "  </object>"]
    return eol.join(out + [" </resources>", ' <build><item objectid="1"/></build>', "</model>", ""]).encode()

def zip_of(members, extra=b"", tail=b""):
    """A ZIP file from (name, method, data): method None stores the data, else it says how to deflate it. Written by hand,
    as Python's zipfile deflates with whatever zlib Python was built with."""
    import zlib
    out = bytearray(); cd = bytearray()
    for name, how, data in members:
        z = data if how is None else deflated(data, how) if isinstance(how, int) else how(data); nm = name.encode()
        h = struct.pack("<HHHHHIIIHH", 20, 0, 0 if how is None else 8, 0, 33, zlib.crc32(data), len(z), len(data), len(nm), len(extra))
        cd += b"PK\1\2" + struct.pack("<H", 20) + h + struct.pack("<HHHII", 0, 0, 0, 0, len(out)) + nm + extra; out += b"PK\3\4" + h + nm + extra + z
    at = len(out); out += cd
    return bytes(out + b"PK\5\6" + struct.pack("<HHHHIIH", 0, 0, len(members), len(members), len(cd), at, len(tail)) + tail)

def t2_3mf(work, quick):
    import vfa2 as V2, vulp_ref as R, zlib
    try: import _vulp as C
    except ImportError:
        check("vfa2 3mf: the _vulp C extension is built", False, "not importable"); return
    rnd = random.Random(78); n = 4 if quick else 6
    # 1. the two compressors: C and the reference write the same bytes, zlib's when Python has the real one
    text = xml_text(6)[:30000]; far = rnd.randbytes(1500)
    raws = {"XML": text, "empty": b"", "one byte": b"x", "two bytes": b"xy", "three equal": b"zzz", "zeros": bytes(40000), "random": rnd.randbytes(20000), "far repeats": far + bytes(31000) + far + rnd.randbytes(900) + far,
            "small alphabet": bytes(rnd.choices(b"abcd", k=30000)), "skewed": bytes(min(255, int(2 ** (rnd.random() * 9)) & 255) for _ in range(20000)), "short": b"<Types/>" * 5}
    raws["many symbols"] = bytes(rnd.choices(range(256), weights=[1 + (i * i) % 251 for i in range(256)], k=70000 if not quick else 40000))
    if quick: raws = {k: v if k in ("random", "many symbols") else v[:7000] for k, v in raws.items()}
    bad = []; real = "ng" not in zlib.ZLIB_RUNTIME_VERSION; odd = 0
    for nm, d in raws.items():
        for m in ZIP_METHODS:
            z = deflated(d, m)
            if zlib.decompress(z, -15) != d: bad.append((nm, hex(m), "zlib cannot read it"))
            try: same = C.deflate(d, m, len(z)) == z == R.deflate(d, m, len(z)) if len(d) < 100 else C.deflate(d, m, len(z)) == z
            except ValueError: same = False
            if not same: bad.append((nm, hex(m), "C and reference differ"))
            how = C.deflate_find(d, z)
            if not how or deflated(d, how) != z: bad.append((nm, hex(m), "not found"))
            if real and m < 0x20:
                o = zlib.compressobj(m & 15, zlib.DEFLATED, -15, 8 + (m >> 4)); odd += o.compress(d) + o.flush() != z
    check(f"vfa2 3mf: C and the reference deflate {len(raws)} inputs to the same bytes with all {len(ZIP_METHODS)} methods, and each is recognised", not bad, str(bad[:5]))
    if odd: skip("vfa2 3mf: the zlib methods give zlib's own bytes", f"this Python's zlib ({zlib.ZLIB_RUNTIME_VERSION}) writes other bytes in {odd} cases")
    else: check("vfa2 3mf: the zlib methods give zlib's own bytes", real or not odd)
    z = deflated(text, 6); strict = []
    for impl in (C, R):
        for a in ((text[:200], 0, 100), (text[:200], 10, 100), (text[:200], 0x10, 100), (text[:200], 0x21, 100), (text[:200], 0x2b, 100), (text[:200], 0x36, 100), (text[:200], 6, 5), (text[:200], 6, 1000)):
            try: impl.deflate(*a); strict.append((impl.__name__, a[1:]))
            except ValueError: pass
    check("vfa2 3mf: unknown methods and wrong sizes are refused", not strict and not C.deflate_find(text, z[:-1]) and not C.deflate_find(text, z + b"\0") and not C.deflate_find(text[:-1], z), str(strict))
    # 2. the XML syntax of the mesh coder
    small = xml_text(n); V = b'<vertex x="1.5" y="2" z="-3"/>'; T = b'<triangle v1="0" v2="1" v3="2"/>'
    cases = {"6 decimals": small, "CRLF": xml_text(n, eol="\r\n"), "one line": xml_text(n, eol=""), "%g": xml_text(n, "%g"), "%.9g": xml_text(n, "%.9g"), "%.17g": xml_text(n, "%.17g"), "three meshes": xml_text(3, meshes=3),
             "attributes": xml_text(n, attrs=' pid="1" p1="0"'), "one-line meshes": xml_text(3, eol="", meshes=3), "cut": small[:len(small) // 2], "triangles first": T * 9 + V * 9 + T * 9, "alternating": (V * 3 + T) * 60,
             "indices too large": V * 3 + b'<triangle v1="0" v2="3" v3="4294967295"/>' * 20 + V * 3 + T * 9, "odd tags": (V + b'<vertex x="1" y="2"/><vertex x=\'1\' y=\'2\' z=\'3\'/><vertex/><triangle v1="1" v2="-1" v3="2"/><triangle v1="01" v2="1" v3="2"/><triangle />< vertex >') * 30,
             "names swapped": b'<vertex z="1" y="2" x="3" w="4"/>\n' * 50 + b'<triangle v3="0" v2="1" v1="2"/>\r' * 50, "not XML": b"The quick brown fox > the lazy dog.\n" * 90, "no tags": b"abc " * 4000, "only >": b">" * 3000, "OBJ text": obj_text(3), "empty": b""}
    mism = []
    for nm, d in cases.items():
        e = C.obj_encode(d, 1)
        if e is None: mism.append(f"{nm}: refused"); continue
        for impl in (C, R):
            try:
                if impl.obj_decode(e, len(d)) != d: mism.append(f"{nm}: {impl.__name__}")
            except ValueError as ex: mism.append(f"{nm}: {impl.__name__}: {ex}")
    check(f"vfa2 3mf: C and the reference decode {len(cases)} kinds of XML exactly", not mism, str(mism[:6]))
    crash = []; disagree = []; stats = {"refused": 0, "identical": 0, "different": 0}
    tiny = [(d, C.obj_encode(d, 1)) for d in (xml_text(2), xml_text(1, "%.9g", meshes=3), xml_text(2, eol="", attrs=' pid="1"'), cases["alternating"][:3000], cases["odd tags"][:2000])]
    for it in range(150 if quick else 900):
        d, e = tiny[it % len(tiny)]; m, how = mutate(e, rnd) if it % 3 else (bytes((*e[:it % 26], rnd.randrange(8), *e[it % 26 + 1:])), "header"); res = []
        for impl in (C, R):
            try: out = impl.obj_decode(m, len(d)); res.append(out); stats["identical" if out == d else "different"] += 1
            except ValueError: res.append(None); stats["refused"] += 1
            except Exception as ex: crash.append((impl.__name__, how, repr(ex))); res.append(None)
        if res[0] != res[1]: disagree.append((it, how))
    check(f"vfa2 3mf: C and the reference agree on damaged XML payloads {stats}", not crash and not disagree, str((crash[:3], disagree[:5])))
    # 3. whole files: what is unpacked, and that every odd ZIP comes back exactly
    png = rnd.randbytes(3000); model = xml_text(8, seed=3); rels = b'<Relationships><Relationship Target="/3D/3dmodel.model" Id="rel0"/></Relationships>' * 4; ini = b"; layer_height = 0.2\n; infill = 15%\n" * 60
    parts = lambda how: [("[Content_Types].xml", how, rels), ("3D/3dmodel.model", how, model), ("Metadata/thumbnail.png", None, png), ("Metadata/print.config", how, ini)]
    good = zip_of(parts(6)); flush = lambda d: (lambda o: o.compress(d[:9999]) + o.flush(zlib.Z_FULL_FLUSH) + o.compress(d[9999:]) + o.flush())(zlib.compressobj(6, zlib.DEFLATED, -15))
    zips = {"zlib 6": good, "miniz 6": zip_of(parts(0x26)), "zlib 1": zip_of(parts(1)), "zlib 9, memLevel 9": zip_of(parts(0x19)), "extra fields and a comment": zip_of(parts(6), extra=b"\x01\x99\x04\0abcd", tail=b"made by a test"),
            "bytes in front": b"PK\3\4 junk" + good, "bytes behind": good + b"\0" * 50, "model with bytes 1 and 2": zip_of([("3D/a.model", 6, b"\1\2" + model)]), "two models": zip_of([("3D/a.model", 0x26, model), ("3D/b.MODEL", 6, xml_text(6, seed=9))])}
    not_ours = {"stored": zip_of([("3D/a.model", None, model)]), "flushed": zip_of([("3D/a.model", flush, model)]), "no directory": good[:good.index(b"PK\1\2")], "not a ZIP": b"PK\3\4" + rnd.randbytes(9000), "damaged data": zip_of([("3D/a.model", lambda d: rnd.randbytes(9000), model)])}
    bad = []
    for nm, d in {**zips, **not_ours}.items():
        s = V2._mf_split(d)
        if (s is None) != (nm in not_ours): bad.append(f"{nm}: {'not ' if s is None else ''}unpacked"); continue
        fid, _, cid, cp, pay, info = V2._encode_3mf_chunk(d, V2.CODER_LZ, None, 5)
        if (cid == V2.CODER_3MF) != (s is not None) and nm != "model with bytes 1 and 2": bad.append(f"{nm}: coder {cid}"); continue
        if V2.FILTERS[fid].decode(_, V2.CODERS[cid].decode(cp, pay, len(d)), len(d)) != d: bad.append(f"{nm}: wrong bytes")
        if nm == "zlib 6" and (len(pay) - len(png)) * 2 > len(d) - len(png): bad.append(f"{nm}: {len(d)} -> {len(pay)}")
    check(f"vfa2 3mf: {len(zips)} kinds of 3MF file are unpacked and come back exactly, {len(not_ours)} others are left alone", not bad, str(bad[:5]))
    bomb = zip_of([("3D/a.model", 9, b"<a>" + bytes(9_000_000 if not quick else 2_000_000))]); s = V2._mf_split(bomb)
    check("vfa2 3mf: a ZIP that unpacks to far more than its size is not unpacked", s is None and len(bomb) < 20_000)
    # one stream that no method makes, listed 200 times: looked at once
    odd = flush(xml_text(4)); one = zip_of([("3D/a.model", lambda d: odd, xml_text(4))]); i = one.index(b"PK\1\2"); j = one.index(b"PK\5\6")
    many = one[:i] + one[i:j] * 200 + b"PK\5\6" + struct.pack("<HHHHIIH", 0, 0, 200, 200, (j - i) * 200, i, 0); saved = V2._native; calls = []
    class Count: deflate_find = staticmethod(lambda a, b: calls.append(len(a)) or C.deflate_find(a, b))
    try: V2._native = Count; s = V2._mf_split(many)
    finally: V2._native = saved
    check("vfa2 3mf: a stream that the ZIP lists 200 times is tried once", s is None and len(calls) == 1, f"{len(calls)} times")
    # payloads that break a rule
    _, _, _, cp, pay, _ = V2._encode_3mf_chunk(good, V2.CODER_LZ, None, 5); count, nr, nt = V2.MF_HEAD.unpack_from(pay); H = V2.MF_HEAD.size; P = V2.MF_PART
    tab = [P.unpack_from(pay, H + i * P.size) for i in range(count)]; k = next(i for i, p in enumerate(tab) if p[0] & 0x80); rest = pay[H + count * P.size:]
    make = lambda t=tab, h=None, r=rest: V2.MF_HEAD.pack(*(h or (len(t), nr, nt))) + b"".join(P.pack(*p) for p in t) + r
    swap = lambda i, p: make([p if j == i else q for j, q in enumerate(tab)])
    r1 = V2.MF_STREAM.unpack_from(rest); t_at = V2.MF_STREAM.size + r1[1] + r1[2]; how, a, b = tab[k]
    wrong = {"unknown method": swap(k, (0x8a, a, b)), "plain part from the text": swap(k, (0x80, a, b)), "another level": swap(k, (0x81 if how != 0x81 else 0x89, a, b)), "output one byte longer": swap(k, (how, a, b + 1)),
             "part taken from the other stream": swap(k, (how & 0x7f, a, b)), "empty part": make(tab + [(0, 0, 0)]), "part missing": make(tab[:-1]), "too many parts": make(h=(1 << 31, nr, nt)), "sizes over the limit": make(h=(count, 1 << 28, nt)),
             "trailing byte": pay + b"\0", "cut": pay[:-1], "head only": pay[:12], "nothing": b"", "R coded with vulp-obj": make(r=b"\x05" + rest[1:]), "unknown stream coder": make(r=b"\x01" + rest[1:]),
             "OBJ syntax in T": make(r=rest[:t_at + V2.MF_STREAM.size + 1 + 5] + b"\0" + rest[t_at + V2.MF_STREAM.size + 1 + 6:]), "deflate part under 64 bytes": make([(6, 40, 40)] + tab)}
    bad = [] if V2._mf_decode(cp, make(), len(good)) == good and rest[t_at] == V2.CODER_OBJ else ["the helper itself"]
    for nm, p in wrong.items():
        try: V2._mf_decode(cp, p, len(good)); bad.append(nm)
        except vx.VFAError: pass
        except Exception as ex: bad.append(f"{nm}: {ex!r}")
    check(f"vfa2 3mf: {len(wrong)} payloads that break a rule are refused", not bad, str(bad))
    try: V2._obj_decode(b"\1", C.obj_encode(small, 1), len(small)); check("vfa2 3mf: a vulp-obj chunk with XML syntax is refused", False, "accepted")
    except vx.VFAError as ex: check("vfa2 3mf: a vulp-obj chunk with XML syntax is refused", "OBJ text" in str(ex), str(ex))
    # 4. the archive
    top = work / "mf_src"; shutil.rmtree(top, ignore_errors=True); d = top / "m"; d.mkdir(parents=True)
    tiny_ = zip_of([("a.model", 6, small[:900])])
    big = zip_of([("3D/3dmodel.model", 6, xml_text(12, seed=4)), ("Metadata/thumbnail.png", None, png)]); assert len(big) > 1 << 14
    files = {"a.3mf": big, "b_note.txt": b"not a model\n" * 900, "c_copy.3mf": big, "d.3MF": zip_of([("3D/3dmodel.model", 0x26, xml_text(12, seed=5))]), "e_flush.3mf": not_ours["flushed"], "f.zip": good + b"\0", "g_text.3mf": ini * 5, "h_tiny.3mf": tiny_, "i_empty.3mf": b"", "j.obj": obj_text(8)}
    for nm, b in files.items(): (d / nm).write_bytes(b)
    def coder_of(arc):
        with vx.open_container(str(arc)) as c:
            c.unlock(None); return {e["path"].split("/")[-1]: {c.chunks[x[0]][3] for x in e["extents"]} for e in c.entries}
    S = V2.CODER_3MF; want = {"a.3mf", "c_copy.3mf", "d.3MF"}
    for label, flags, names in (("--method cm", ["--method", "cm"], want), ("--3mf on", ["--3mf", "on"], want), ("--3mf on --solid", ["--3mf", "on", "--solid"], want), ("--3mf on, 4 KiB chunks", ["--3mf", "on", "--chunk-exp", "12"], set()),
                                ("--3mf on --no-dedup", ["--3mf", "on", "--no-dedup"], want), ("default", [], set()), ("--method cm --3mf off", ["--method", "cm", "--3mf", "off"], set())):
        arc = work / "mf.vfa"; r = vfa("c", arc, "m", "--format", "vfa2", "--threads", "1", *flags, cwd=top)
        if not check(f"vfa2 3mf: 'vfa c {label}' creates an archive", r.returncode == 0, r.stderr[-300:]): continue
        by = coder_of(arc)
        check(f"vfa2 3mf: {label}: vulp-3mf is used for {len(names)} of the files", {k for k, v in by.items() if S in v} == names, str(by))
        ok, why = extract_cmp(arc, d, work); check(f"vfa2 3mf: {label}: 'vfa t' passes, extracts byte-identically", ok and vfa("t", arc).returncode == 0, why)
        if names:
            arc2 = work / "mf2.vfa"; vfa("c", arc2, "m", "--format", "vfa2", "--threads", "4", *flags, cwd=top)
            check(f"vfa2 3mf: {label}: 4 threads write the same bytes", arc.read_bytes() == arc2.read_bytes())
    p = build2(work / "mf_enc.vfa", [("z/a.3mf", good)], coder=V2.CODER_LZ, filt=None, mf=True, password=b"pw", kdf=(1, 8192, 1))
    with vx.open_container(str(p)) as c:
        c.unlock("pw"); check("vfa2 3mf: encrypted archive", [x[3] for x in c.chunks] == [S] and b"".join(bytes(x) for x in c.iter_entry(next(e for e in c.entries if e["size"]))) == good)
    src3 = {"z/a.3mf": good, "z/b.txt": b"hello " * 300}; res = {"refused": 0, "identical": 0}; bad = []
    p = build2(work / "mf_dmg.vfa", list(src3.items()), coder=V2.CODER_LZ, filt=None, mf=True); arc_b = p.read_bytes(); q = work / "mf_dmg2.vfa"
    for _ in range(200 if quick else 1000):
        m, how = mutate(arc_b, rnd); q.write_bytes(m)
        try:
            with vx.open_container(str(q)) as c:
                c.unlock(None); same = all(b"".join(bytes(x) for x in c.iter_entry(e)) == src3[e["path"]] for e in c.entries if e["entry_type"] == vx.ET_FILE)
            res["identical"] += same
            if not same: bad.append((how, "wrong output"))
        except vx.VFAError: res["refused"] += 1
        except Exception as ex: bad.append((how, repr(ex)))
    for _ in range(300 if quick else 2000):                  # past the checksums: the decoder itself on damaged payloads
        m, how = mutate(pay, rnd)
        try: V2._mf_decode(cp, m, len(good))
        except vx.VFAError: pass
        except Exception as ex: bad.append((how, repr(ex)))
    check(f"vfa2 3mf: damaged archives and payloads are refused cleanly, never wrong {res}", not bad and res["refused"], str(bad[:4]))
    import vfa as VC
    large = work / "mf_large.3mf"
    with open(large, "wb") as fh: fh.write(good); fh.truncate(12 << 20)
    a = VC.build_argparser().parse_args(["c", "x.vfa", "y", "--format", "vfa2", "--3mf", "on", "--threads", "8", "--max-ram-mib", "9000"])
    n1, n2 = (VC._v2_workers(a, list(VC.iter_tree([str(x)])), V2.CODER_LZ, 1 << 26) for x in (large, d / "a.3mf")); large.unlink()
    check("vfa2 3mf: the memory budget covers the largest 3MF file", n1 < n2 and (n1 == 1 or n1 * V2.mf_model_bytes(12 << 20, 0) <= 9000 << 20), f"{n1}, {n2} workers")
    app = work / "mf_app.vfa"; vfa("c", app, "m/b_note.txt", "--format", "vfa2", cwd=top); vfa("a", app, "m/d.3MF", "--3mf", "on", cwd=top)
    by = coder_of(app); check("vfa2 3mf: 'vfa a --3mf on' appends a 3MF chunk to an ordinary archive", by["d.3MF"] == {S} and by["b_note.txt"] == {V2.CODER_LZ}, str(by))
    p = build2(work / "mf_ref.vfa", [("z/a.3mf", good)], coder=V2.CODER_LZ, filt=None, mf=True); saved = V2._native; V2._native = R
    try:
        out = work / "mf_ref_out"; shutil.rmtree(out, ignore_errors=True); open_extract(p, out)
        check("vfa2 3mf: the pure-Python reference extracts a C-encoded archive", (out / "z/a.3mf").read_bytes() == good)
    finally: V2._native = saved
    saved = V2.CODERS.pop(S)
    try:
        try: open_extract(p, work / "mf_old_out"); check("vfa2 refuse: a reader without vulp-3mf names the coder", False, "accepted")
        except vx.VFAError as ex: check("vfa2 refuse: a reader without vulp-3mf names the coder", "coder id 6" in str(ex), str(ex))
    finally: V2.CODERS[S] = saved
    for params, what in ((b"", "0 bytes"), (b"\x02", "model 2"), (b"\x01\0", "2 bytes")):
        try: V2._mf_decode(params, pay, len(good)); check(f"vfa2 3mf: params {what} refused", False, "accepted")
        except vx.VFAError as ex: check(f"vfa2 3mf: params {what} refused with a reason ({str(ex)[:60]})", "parameters" in str(ex) or "model" in str(ex), str(ex))
    for argv, why in ((["--format", "vfa2", "--method", "tans", "--3mf", "on"], "--3mf on needs"), (["--format", "vfa1", "--3mf", "on"], "--format vfa2 only")):
        r = vfa("c", work / "mf_no.vfa", "m/b_note.txt", *argv, cwd=top, expect=None)
        check(f"vfa2 3mf: '{' '.join(argv)}' is refused", r.returncode != 0 and why in r.stderr + r.stdout, r.stderr[-200:])

# ================================================================ VFA2: vulp-stl (binary STL meshes)
# All models are generated here, with integer arithmetic only, so the tests ship nobody's files.

def stl_f32(num, den):
    """The f32 bit pattern nearest to num / den (which must not be tiny or huge)."""
    if not num: return 0
    sh = 24 - abs(num).bit_length() + den.bit_length()
    if (abs(num) << sh) // den >> 24: sh -= 1
    q = ((abs(num) << (sh + 1)) // den + 1) >> 1
    if q >> 24: q >>= 1; sh -= 1
    return (0x80000000 if num < 0 else 0) | (150 - sh) << 23 | (q & 0x7fffff)

def stl_sphere(n, den=1 << 20, seed=1):
    """Triangles (normal, 3 corners, attribute) of a bumpy closed shape: a cube of n x n x 6 cells pushed towards a
    sphere. den: coordinates are multiples of 1/den (1000 = what an exporter with 3 decimals writes)."""
    import math
    rnd = random.Random(seed); verts = {}; out = []
    def corner(p):
        if p not in verts:
            l = math.isqrt(sum(x * x for x in p) << 20) + 1; r = 50 * den + rnd.randrange(den)
            verts[p] = tuple((x * r << 10) // l for x in p)
        return verts[p]
    for ax in range(3):
        for side in (-n, n):
            for u in range(-n, n, 2):
                for v in range(-n, n, 2):
                    def at(a, b): q = [0] * 3; q[ax] = side; q[(ax + 1) % 3] = a; q[(ax + 2) % 3] = b; return corner(tuple(q))
                    a, b, c, d = at(u, v), at(u + 2, v), at(u + 2, v + 2), at(u, v + 2)
                    out += [(a, b, c), (a, c, d)] if side > 0 else [(a, c, b), (a, d, c)]
    res = []
    for t in out:
        e = [t[1][i] - t[0][i] for i in range(3)]; f = [t[2][i] - t[0][i] for i in range(3)]
        nr = [e[1] * f[2] - e[2] * f[1], e[2] * f[0] - e[0] * f[2], e[0] * f[1] - e[1] * f[0]]
        res.append(([stl_f32(x << 20, math.isqrt(sum(y * y for y in nr) << 40) or 1) for x in nr],
                    [[stl_f32(x, den) for x in p] for p in t], 0))
    return res

def stl_file(tris, header=b"made by test_vfa.py"):
    return header.ljust(80, b"\0") + struct.pack("<I", len(tris)) + b"".join(
        struct.pack("<12IH", *n, *p[0], *p[1], *p[2], a) for n, p, a in tris)

def t2_stl(work, quick):
    import vfa2 as V2, vulp_ref as R
    try:
        import _vulp as C
    except ImportError:
        check("vfa2 stl: the _vulp C extension is built", False, "not importable"); return
    rnd = random.Random(3141); n = 6 if quick else 10
    ball = stl_sphere(n); dec3 = stl_sphere(n, 1000, 2); shuffled = list(ball); rnd.shuffle(shuffled)
    odd = [0, 1 << 31, 0x7f800000, 0xff800000, 0x7fc00000, 0xffffffff, 1, 0x80000001, 0x7f7fffff, 0xff7fffff, 0x3f800000, 0x00800000]
    pick = lambda: rnd.choice(odd)
    fan = [([0, 0, 0], [[0, 0, 0], [stl_f32(i, 7), 0, 0], [0, stl_f32(i, 9), 0]], 0) for i in range(1, 300)]
    cases = {"bumpy sphere": stl_file(ball), "3 decimals": stl_file(dec3), "shuffled triangles": stl_file(shuffled),
             "coloured": stl_file([(a, b, rnd.choice((0, 0x8000 | 31, 0xffff))) for a, b, _ in ball[:300]]),
             "zero normals": stl_file([([0, 0, 0], b, 0) for _, b, _ in ball[:300]]),
             "infinities, NaNs, -0, denormals": stl_file([([pick() for _ in range(3)], [[pick() for _ in range(3)] for _ in range(3)], 7) for _ in range(300)]),
             "one point, over and over": stl_file([([0, 0, 0], [[5, 5, 5]] * 3, 0)] * 200),
             "299 open edges at one vertex": stl_file(fan), "random bytes": rnd.randbytes(84 + 50 * 80 + 13),
             "no triangles": b"x" * 40, "empty": b"", "leftovers": stl_file(ball[:50]) + b"exported yesterday"}
    # 1. C == pure-Python reference, bit for bit, and each decodes the other's output
    mism = []; runs = 0
    for nm, d in cases.items():
        pre = 84 if len(d) >= 84 else len(d)
        for dec in (0, 3, 5):
            nt = (len(d) - pre) // 50; e = C.stl_encode(d, dec, pre, nt); r = R.stl_encode(d, dec, pre, nt); runs += 1
            if e is None or e != r: mism.append(f"encode {nm} decimals {dec}: C {len(e or b'')} B vs reference {len(r or b'')} B")
            elif C.stl_decode(e, len(d), dec, pre, nt) != d or R.stl_decode(e, len(d), dec, pre, nt) != d: mism.append(f"decode {nm} decimals {dec}")
    check(f"vfa2 stl: C == pure-Python reference bit for bit, both decode it exactly ({runs} runs: odd floats, no shared corners, ...)", not mism, str(mism[:4]))
    big = stl_file(stl_sphere(30 if quick else 60, seed=5)); nt = (len(big) - 84) // 50
    dec = C.stl_probe(big[84:]); e = C.stl_encode(big, dec, 84, nt); lz = min(len(C.lz_encode(x, 9)) for x in (big, C.filter_fwd(2, b"\x04\x00", big)))
    check(f"vfa2 stl: less than 2/3 of vulp-lz -9 on a {nt:,}-triangle mesh ({len(e):,} B vs {lz:,} B)", len(e) * 3 < lz * 2 and C.stl_decode(e, len(big), dec, 84, nt) == big)
    check("vfa2 stl: the probe finds 3 decimals, full precision, and that text is not triangles",
          (C.stl_probe(cases["3 decimals"][84:]), C.stl_probe(big[84:]), C.stl_probe(b"facet normal 0.5 0.25 0.125\n outer loop\n" * 900)) == (3, 0, -1))
    # 2. strict decoding, and corrupted payloads: no crash, both decoders agree
    src = cases["3 decimals"][:84 + 50 * 60]; enc = C.stl_encode(src, 3, 84, 60); strict = []
    for what, a in (("truncated by 1", (enc[:-1], len(src), 3, 84, 60)), ("one trailing byte", (enc + b"\0", len(src), 3, 84, 60)),
                    ("empty payload", (b"", len(src), 3, 84, 60)), ("6 decimals", (enc, len(src), 6, 84, 60)), ("-1 decimals", (enc, len(src), -1, 84, 60)),
                    ("61 triangles", (enc, len(src), 3, 84, 61)), ("prefix past the end", (enc, len(src), 3, len(src) + 1, 0)), ("negative prefix", (enc, len(src), 3, -1, 60)),
                    ("raw size above 2^28", (enc, (1 << 28) + 1, 3, 84, 60))):
        for impl in (C, R):
            try: impl.stl_decode(*a); strict.append(f"{impl.__name__} accepted {what}")
            except ValueError: pass
    check("vfa2 stl: truncated and padded payloads and parameters out of range are refused (C and reference)", not strict, str(strict))
    crash = []; disagree = []; stats = {"refused": 0, "identical": 0, "different": 0}
    for k in range(200 if quick else 1000):
        m, _ = mutate(enc, rnd); a = (len(src), 3, 84, 60) if k % 4 else (len(src), rnd.randrange(6), rnd.randrange(85), rnd.randrange(61)); res = []
        for impl in ((C, R) if k % 5 == 0 else (C,)):
            try: out = impl.stl_decode(m, *a); res.append(out); stats["identical" if out == src else "different"] += 1
            except ValueError: res.append("refused"); stats["refused"] += 1
            except Exception as ex: crash.append(f"{impl.__name__}: {ex!r}")
        if len(res) == 2 and res[0] != res[1]: disagree.append(k)
    check(f"vfa2 stl: corrupted payloads never crash either decoder {stats}", not crash, str(crash[:3]))
    check("vfa2 stl: C and reference decoders agree on corrupted payloads (accept/refuse and bytes)", not disagree, str(disagree[:5]))
    # 3. the archive: who gets vulp-stl, every mode round-trips, same bytes for any thread count
    top = work / "stl_src"; shutil.rmtree(top, ignore_errors=True); d = top / "m"; d.mkdir(parents=True)
    files = {"a_ball.stl": big, "b_note.txt": b"not a mesh\n" * 900, "c_copy.stl": big, "d_dec.STL": stl_file(stl_sphere(24, 1000, 9)),
             "e_text.stl": b"solid x\n" + b" facet normal 0 0 1\n  outer loop\n" * 4000, "f_cut.stl": big[:-1000], "g_tail.bin": stl_file(stl_sphere(20, seed=11)) + b"tail" * 9,
             "h_noise.stl": bytes(80) + struct.pack("<I", 1000) + rnd.randbytes(50_000), "i_tiny.stl": stl_file(ball[:3]), "j_header.stl": big[:84], "k_empty.stl": b""}
    for nm, b in files.items(): (d / nm).write_bytes(b)
    def coder_of(arc):
        with vx.open_container(str(arc)) as c:
            c.unlock(None); return {e["path"].split("/")[-1]: {c.chunks[x[0]][3] for x in e["extents"]} for e in c.entries}, len(c.chunks)
    S = V2.CODER_STL; want = {"a_ball.stl", "c_copy.stl", "d_dec.STL", "g_tail.bin"}
    for label, flags, on in (("--method cm", ["--method", "cm"], True), ("--stl on", ["--stl", "on"], True), ("--stl on --solid", ["--stl", "on", "--solid"], True),
                             ("--stl on, 64 KiB chunks", ["--stl", "on", "--chunk-exp", "16"], True), ("--stl on --no-dedup", ["--stl", "on", "--no-dedup"], True),
                             ("--stl on --filter none", ["--stl", "on", "--filter", "none"], True),
                             ("default", [], False), ("--method cm --stl off", ["--method", "cm", "--stl", "off"], False)):
        arc = work / "stl.vfa"; r = vfa("c", arc, "m", "--format", "vfa2", "--threads", "1", *flags, cwd=top)
        if not check(f"vfa2 stl: 'vfa c {label}' creates an archive", r.returncode == 0, r.stderr[-300:]): continue
        by, _ = coder_of(arc); got = {k for k, v in by.items() if S in v}
        if "--no-dedup" not in flags: got.discard("f_cut.stl")        # refers to a_ball.stl's chunk, see below
        if got: got |= {k for k in want if by[k] != {S}} and {"(partly)"}
        check(f"vfa2 stl: {label}: vulp-stl is used for {'the binary STL files only' if on else 'nothing'}", got == (want if on else set()), str(by))
        ok, why = extract_cmp(arc, d, work); check(f"vfa2 stl: {label}: 'vfa t' passes, extracts byte-identically", ok and vfa("t", arc).returncode == 0, why)
        if on:
            arc2 = work / "stl2.vfa"; vfa("c", arc2, "m", "--format", "vfa2", "--threads", "4", *flags, cwd=top)
            check(f"vfa2 stl: {label}: 4 threads write the same bytes", arc.read_bytes() == arc2.read_bytes())
    vfa("c", arc, "m", "--format", "vfa2", "--stl", "on", cwd=top)
    with vx.open_container(str(arc)) as c:
        c.unlock(None); ext = {e["path"].split("/")[-1]: e["extents"] for e in c.entries}
        check("vfa2 stl: an identical second STL file is stored once", ext["a_ball.stl"] == ext["c_copy.stl"], str(ext["c_copy.stl"]))
        check("vfa2 stl: a mostly identical STL file refers to the first one's chunk", {x[0] for x in ext["f_cut.stl"]} & {x[0] for x in ext["a_ball.stl"]}, str(ext["f_cut.stl"]))
    p = build2(work / "stl_enc.vfa", [("z/a.stl", big)], coder=V2.CODER_LZ, filt=None, stl=True, password=b"pw", kdf=(1, 8192, 1))
    with vx.open_container(str(p)) as c:
        c.unlock("pw"); check("vfa2 stl: encrypted archive", [x[3] for x in c.chunks] == [S] and b"".join(bytes(x) for x in c.iter_entry(next(e for e in c.entries if e["size"]))) == big)
    # a file that is cut short or grows between the size check and the read loses nothing
    class Odd(io.BytesIO):
        def __init__(self, b, size): super().__init__(b); self.size = size
        def seek(self, o, w=0): return self.size if w == 2 else super().seek(o, w)
    bad = []
    for real, claimed in ((big[:-777], len(big)), (big[:84], len(big)), (big[:30], len(big)), (big + b"more" * 5000, len(big))):
        with open(work / "stl_odd.vfa", "wb") as f:
            w = V2.Writer2(f, coder=V2.CODER_LZ, filt=None, stl=True, chunk_size=1 << 18); w.add_file("z", 0o644, 0, Odd(real, claimed)); w.close()
        with vx.open_container(str(work / "stl_odd.vfa")) as c:
            c.unlock(None)
            if b"".join(bytes(x) for x in c.iter_entry(c.entries[0])) != real: bad.append((len(real), claimed))
    check("vfa2 stl: a file that shrinks or grows while being read is stored as read", not bad, str(bad))
    # odd and damaged STL files: whatever the bytes are, they come back
    body = big[84:84 + 50 * 400]; nan = bytearray(body); text = (b"facet normal 0 0 1\n outer loop\n  vertex 1.5 2.25 3\n" * 500)[:len(body)]
    for _ in range(300): struct.pack_into("<I", nan, 50 * rnd.randrange(400) + 4 * rnd.randrange(12), rnd.choice(odd))
    oddf = {f"count {c}": bytes(80) + struct.pack("<I", c) + body for c in (0, 1, 399, 401, 85899345, 85899346, 0x7fffffff, 0xffffffff)}      # 50 * 85899346 passes 2^32
    oddf |= {f"{k} trailing bytes": stl_file(ball[:100]) + rnd.randbytes(k) for k in (1, 49, 50, 4095, 4096, 9000)}
    oddf |= {"NaNs and infinities": big[:80] + struct.pack("<I", 400) + nan, "text with a matching count": b"solid x".ljust(80) + struct.pack("<I", 400) + text,
             "binary named solid": b"solid x".ljust(80) + struct.pack("<I", 400) + body, "records out of step": big[:80] + struct.pack("<I", 400) + body[7:] + bytes(7),
             "zeroed middle": big[:80] + struct.pack("<I", 400) + body[:5000] + bytes(9000) + body[14000:], "all 0xff": b"\xff" * 80 + struct.pack("<I", 400) + b"\xff" * 20000}
    bad = []
    for kw in (dict(coder=V2.CODER_LZ), dict(coder=V2.CODER_CM, solid=True, chunk_size=5000), dict(coder=V2.CODER_LZ, chunk_size=4096, cdc=True)):
        p = build2(work / "stl_oddf.vfa", [(f"z/{i}", b) for i, b in enumerate(oddf.values())], filt=None, stl=True, **kw)
        with vx.open_container(str(p)) as c:
            c.unlock(None); got = {e["path"]: b"".join(bytes(x) for x in c.iter_entry(e)) for e in c.entries if e["entry_type"] == vx.ET_FILE}
        bad += [(k, kw) for i, (k, b) in enumerate(oddf.items()) if got[f"z/{i}"] != b]
    check(f"vfa2 stl: {len(oddf)} odd STL files (wrong counts, trailing data, NaNs, text, ...) come back exactly", not bad, str(bad[:4]))
    # damaged archives with vulp-stl chunks: refused with a VFAError, or the damage did not matter
    src3 = {"z/a.stl": stl_file(ball[:300]) + b"tail", "z/b.txt": b"hello " * 300}; res = {"refused": 0, "identical": 0}; bad = []
    p = build2(work / "stl_dmg.vfa", list(src3.items()), coder=V2.CODER_LZ, filt=None, stl=True); arc_b = p.read_bytes(); q = work / "stl_dmg2.vfa"
    for k in range(200 if quick else 1500):
        m, how = mutate(arc_b, rnd); q.write_bytes(m)
        try:
            with vx.open_container(str(q)) as c:
                c.unlock(None); same = all(b"".join(bytes(x) for x in c.iter_entry(e)) == src3[e["path"]] for e in c.entries if e["entry_type"] == vx.ET_FILE)
            res["identical"] += same
            if not same: bad.append((how, "wrong output"))
        except vx.VFAError: res["refused"] += 1
        except Exception as ex: bad.append((how, repr(ex)))
    check(f"vfa2 stl: damaged archives are refused cleanly, never wrong {res}", not bad and res["refused"], str(bad[:4]))
    # the worker count allows for meshes whose triangles share nothing, but only when a large STL file is packed
    import vfa as V
    large = work / "stl_large.stl"; nt = (17 << 20) // 50
    with open(large, "wb") as f: f.write(bytes(80) + struct.pack("<I", nt)); f.truncate(84 + 50 * nt)
    a = V.build_argparser().parse_args(["c", "x.vfa", "y", "--format", "vfa2", "--stl", "on", "--threads", "8", "--max-ram-mib", "1024"])
    n1, n2 = (V._v2_workers(a, list(V.iter_tree([str(x)])), V2.CODER_LZ, 1 << 26) for x in (large, d / "a_ball.stl")); large.unlink()
    check("vfa2 stl: the memory budget covers the largest mesh a chunk can hold", V2.stl_model_bytes(1 << 26) == (64 + 352) << 20 and n1 < n2
          and n1 * ((128 << 20) + V2.stl_model_bytes(84 + 50 * nt)) <= 1 << 30, f"{n1} workers with a 17 MB STL file, {n2} without")
    # 4. appending, the pure-Python fallback, and refusals by name
    plain = work / "stl_app.vfa"; vfa("c", plain, "m/b_note.txt", "--format", "vfa2", cwd=top); vfa("a", plain, "m/d_dec.STL", "--stl", "on", cwd=top)
    by, _ = coder_of(plain); check("vfa2 stl: 'vfa a --stl on' appends an STL chunk to an ordinary archive", by["d_dec.STL"] == {S} and by["b_note.txt"] == {V2.CODER_LZ}, str(by))
    p = build2(work / "stl_ref.vfa", [("z/a.stl", cases["3 decimals"])], coder=V2.CODER_LZ, filt=None, stl=True)
    by, _ = coder_of(p); saved = V2._native; V2._native = R
    try:
        out = work / "stl_ref_out"; shutil.rmtree(out, ignore_errors=True); open_extract(p, out)
        check("vfa2 stl: the pure-Python reference extracts a C-encoded archive", by["a.stl"] == {S} and (out / "z/a.stl").read_bytes() == cases["3 decimals"], str(by))
    finally: V2._native = saved
    saved = V2.CODERS.pop(S)
    try:
        try: open_extract(p, work / "stl_old_out"); check("vfa2 refuse: a reader without vulp-stl names the coder", False, "accepted")
        except vx.VFAError as ex: check("vfa2 refuse: a reader without vulp-stl names the coder", "coder id 4" in str(ex), str(ex))
    finally: V2.CODERS[S] = saved
    for params, what in ((b"", "0 bytes"), (b"\x02" + bytes(6), "model 2"), (V2.STL_PARAMS.pack(1, 6, 0, 0), "6 decimals"),
                         (V2.STL_PARAMS.pack(1, 0, 0, 1 << 31), "2^31 triangles"), (V2.STL_PARAMS.pack(1, 0, 0, 0) + b"\0", "8 bytes")):
        try: V2._stl_decode(params, b"\0" * 8, 4); check(f"vfa2 stl: params {what} refused", False, "accepted")
        except vx.VFAError as ex: check(f"vfa2 stl: params {what} refused with a reason ({str(ex)[:60]})", True)
    for argv, why in ((["--format", "vfa2", "--method", "tans", "--stl", "on"], "--stl on needs"), (["--format", "vfa1", "--stl", "on"], "--format vfa2 only")):
        r = vfa("c", work / "stl_no.vfa", "m/b_note.txt", *argv, cwd=top, expect=None)
        check(f"vfa2 stl: '{' '.join(argv)}' is refused", r.returncode != 0 and why in r.stderr + r.stdout, r.stderr[-200:])

def t2_dedup(work, corpus):
    import vfa2 as V2
    if not V2.NATIVE: skip("vfa2 dedup", "needs the _vulp extension"); return
    rnd = random.Random(77)
    base = rnd.randbytes(3 << 20)
    shifted = b"a different header " * 50 + base[:1 << 20] + rnd.randbytes(70_000) + base[1 << 20:]   # inserts move offsets
    d = work / "dd"; shutil.rmtree(d, ignore_errors=True); (d / "s").mkdir(parents=True)
    (d / "s/v100.bin").write_bytes(base); (d / "s/v110.bin").write_bytes(shifted)
    sizes = {}
    for flags in ([], ["--no-dedup"], ["--solid"]):
        arc = work / f"dd_{'_'.join(f.strip('-') for f in flags) or 'default'}.vfa"
        vfa("c", arc, "s", "--format", "vfa2", *flags, cwd=d)
        ok, why = extract_cmp(arc, d / "s", work); sizes[" ".join(flags) or "non-solid"] = arc.stat().st_size
        check(f"vfa2 dedup: shifted near-duplicate files round-trip ({' '.join(flags) or 'non-solid'})", ok, why)
    (d / "same").mkdir(exist_ok=True); (d / "same/a.bin").write_bytes(base[:1 << 20]); (d / "same/b.bin").write_bytes(base[:1 << 20])
    for flags, want in (([], 1), (["--no-dedup"], 2)):
        arc = work / f"dd_same_{len(flags)}.vfa"; vfa("c", arc, "same", "--format", "vfa2", *flags, cwd=d)
        with vx.open_container(str(arc)) as c:
            c.unlock(None)
            check(f"vfa2 dedup: two identical files -> {len(c.chunks)} chunk(s) {' '.join(flags) or '(default)'}", len(c.chunks) == want)
    check(f"vfa2 dedup: non-solid archive of two near-duplicates {sizes['non-solid']:,} B vs {sizes['--no-dedup']:,} B without dedup",
          sizes["non-solid"] < 0.6 * sizes["--no-dedup"])
    with vx.open_container(str(work / "dd_default.vfa")) as c:
        c.unlock(None)
        v110 = next(e for e in c.entries if e["path"].endswith("v110.bin")); v100 = next(e for e in c.entries if e["path"].endswith("v100.bin"))
        own = {ch for ch, _, _ in v100["extents"]}
        check(f"vfa2 dedup: v110.bin borrows extents from v100.bin's chunk ({len(v110['extents'])} extents)",
              any(ch in own for ch, _, _ in v110["extents"]))
        seen = []; orig = c.chunk_data
        c.chunk_data = lambda i: (seen.append(i), orig(i))[1]
        out = work / "dd_ra"; shutil.rmtree(out, ignore_errors=True)
        c.extract(str(out), members=["s/v110.bin"])
        check(f"vfa2 dedup: random access to the deduplicated member decodes {len(set(seen))} chunk(s), "
              f"({len(seen)} chunk requests, cache hits included)", (out / "s/v110.bin").read_bytes() == shifted and len(set(seen)) <= 2)
    p = build2(work / "dd_enc.vfa", [("z/a", base[:1 << 20]), ("z/b", base[:1 << 20])], password=b"pw", kdf=(1, 1024, 1), cdc=True)
    with vx.open_container(str(p)) as c:
        c.unlock("pw")
        check("vfa2 dedup is off when encrypting (identical files get separate chunks)", len(c.chunks) == 2)
    # duplicate paths whose extents span chunks (chunk-major extraction must not open one target twice)
    # the second entry shares the first one's bytes (dedup references back into its chunks) plus a new tail
    first = base[:300_000]; second = first + base[900_000:1_000_000]
    for solid in (False, True):
        p = build2(work / f"dd_dup_{solid}.vfa", [("z/a", first), ("z/a", second)], coder=3, filt=None,
                   solid=solid, chunk_size=1 << 16, cdc=True)
        out = work / "dd_dup_out"; shutil.rmtree(out, ignore_errors=True)
        try:
            open_extract(p, out)
            check(f"vfa2: duplicate paths spanning chunks extract, last entry wins ({'solid' if solid else 'non-solid'})",
                  (out / "z/a").read_bytes() == second and not list(out.rglob("*.vfapart")))
        except Exception as e:
            check(f"vfa2: duplicate paths spanning chunks extract, last entry wins ({'solid' if solid else 'non-solid'})", False, repr(e))
    # case aliases ("z/A" then "z/a"): kept apart on a case-sensitive destination, coalesced (last wins) on a
    # case-insensitive one such as default macOS - simulated by forcing the probes (volume: ASCII case folds)
    p = build2(work / "dd_case.vfa", [("z/A", first), ("z/a", second), ("..z/A", first), ("..z/a", second)],
               dirs=("z", "..z"), coder=3, filt=None, solid=True, chunk_size=1 << 16, cdc=True)
    real, real_same = vx._case_insensitive, vx._same_on_volume
    for forced in (None, True):
        out = work / "dd_case_out"; shutil.rmtree(out, ignore_errors=True); out.mkdir()
        ci = real(str(out)) if forced is None else forced
        vx._case_insensitive = (lambda d, v=ci: v)
        if forced: vx._same_on_volume = lambda d, a, b: a.lower() == b.lower()
        try:
            open_extract(p, out)
            ok = True
            for top in ("z", "..z"):     # "..z" is a name inside dest, not a parent reference
                names = sorted(q.name for q in (out / top).iterdir())
                if ci:   # one file survives, holding the last entry's bytes (its name is the volume's business)
                    ok &= len(names) == 1 and (out / top / names[0]).read_bytes() == second
                else:
                    ok &= names == ["A", "a"] and (out / top / "A").read_bytes() == first and (out / top / "a").read_bytes() == second
            check(f"vfa2: case-alias paths on a case-{'in' if ci else ''}sensitive destination "
                  f"({'coalesced, last wins' if ci else 'kept apart'})", ok, repr(names))
        except Exception as e:
            check(f"vfa2: case-alias paths (case-{'in' if ci else ''}sensitive)", False, repr(e))
        finally:
            vx._case_insensitive, vx._same_on_volume = real, real_same
    # a directory already at dest that links to another one: d1/a and d2/a are one file (last entry wins)
    if os.name != "nt":
        p = build2(work / "dd_link.vfa", [("z/d1/a", first), ("z/d2/a", second)], dirs=(), coder=3, filt=None,
                   solid=True, chunk_size=1 << 16, cdc=True)
        out = work / "dd_link_out"; shutil.rmtree(out, ignore_errors=True)
        (out / "z/d1").mkdir(parents=True); os.symlink("d1", out / "z/d2")
        try:
            open_extract(p, out)
            check("vfa2: two paths through a symlinked directory already at dest are one file (last entry wins)",
                  (out / "z/d1/a").read_bytes() == second and not list(out.rglob("*.vfapart")))
        except Exception as e:
            check("vfa2: two paths through a symlinked directory already at dest are one file (last entry wins)", False, repr(e))
    # ...but names that only LOOK alike (ss/\u00df, NFC/NFD, I-with-dot/i+dot) are merged only if the volume itself
    # says so: here a case-sensitive one stands in for NTFS, which keeps them all apart; no file may be dropped
    if not vx._case_insensitive(str(work)):
        names = ["ss", "\u00df", "\u00e9", "e\u0301", "\u0130", "i\u0307"]
        p = build2(work / "dd_fold.vfa", [(f"z/{n}", first[:1000 + i]) for i, n in enumerate(names)], coder=3, filt=None)
        out = work / "dd_fold_out"; shutil.rmtree(out, ignore_errors=True); out.mkdir()
        real = vx._case_insensitive; vx._case_insensitive = lambda d: True
        try:
            open_extract(p, out)
            check("vfa2: names that fold alike but the volume keeps apart (ss/\u00df, NFC/NFD, \u0130/i\u0307) all extract",
                  all((out / "z" / n).read_bytes() == first[:1000 + i] for i, n in enumerate(names)))
        except Exception as e:
            check("vfa2: names that fold alike but the volume keeps apart all extract", False, repr(e))
        finally:
            vx._case_insensitive = real
    # a final name equal to another entry's temporary name: "a" reuses "a.vfapart"'s first chunk, so both are open at once
    p = build2(work / "dd_tmp.vfa", [("z/a.vfapart", first[:70_000]), ("z/a", second)], coder=3, filt=None,
               solid=True, chunk_size=1 << 16, cdc=True)
    out = work / "dd_tmp_out"; shutil.rmtree(out, ignore_errors=True)
    try:
        open_extract(p, out)
        check("vfa2: an entry named like another's temporary file (a, a.vfapart) extracts both intact",
              (out / "z/a").read_bytes() == second and (out / "z/a.vfapart").read_bytes() == first[:70_000]
              and sorted(q.name for q in (out / "z").iterdir()) == ["a", "a.vfapart"])
    except Exception as e:
        check("vfa2: an entry named like another's temporary file (a, a.vfapart) extracts both intact", False, repr(e))
    # without the C extension, content-defined dedup still runs (pure-Python chunker) and the archive is identical
    import vulp_ref
    files = [("z/v100.bin", base[:1_500_000]), ("z/v110.bin", shifted[:1_500_000])]
    pn = build2(work / "dd_nat.vfa", files, coder=0, filt=0, cdc=True, chunk_size=1 << 20)
    saved = V2._native, V2.NATIVE
    V2._native, V2.NATIVE = vulp_ref, False
    try:
        pr = build2(work / "dd_ref.vfa", files, coder=0, filt=0, cdc=True, chunk_size=1 << 20)
    finally:
        V2._native, V2.NATIVE = saved
    check(f"vfa2 dedup without the C extension: same archive as with it ({pr.stat().st_size:,} B, stored coder)",
          pn.read_bytes() == pr.read_bytes() and pr.stat().st_size < 2_500_000, f"{pn.stat().st_size} vs {pr.stat().st_size}")
    # chunks smaller than a default segment (4-32 KiB): segments shrink to fit, so shifted copies still dedup
    for cexp in (12, 15):
        sz = {}
        for cdc in (True, False):
            q = build2(work / f"dd_small_cs_{cexp}_{cdc}.vfa", [("z/v100.bin", base[:400_000]), ("z/v110.bin", shifted[:400_000])],
                       coder=0, filt=0, solid=True, chunk_size=1 << cexp, cdc=cdc)
            sz[cdc] = q.stat().st_size
            out = work / "dd_small_cs_out"; shutil.rmtree(out, ignore_errors=True); open_extract(q, out)
            ok_rt = (out / "z/v100.bin").read_bytes() == base[:400_000] and (out / "z/v110.bin").read_bytes() == shifted[:400_000]
        check(f"vfa2 dedup with {1 << cexp >> 10} KiB chunks: {sz[True]:,} B vs {sz[False]:,} B without CDC, round-trips",
              ok_rt and sz[True] < sz[False] * 0.7)
    # a chunk-boundary case: dedup references into the unflushed buffer and across flushes, small chunks
    files = [("z/a", base[:600_000]), ("z/b", base[:600_000]), ("z/c", base[100_000:700_000])]
    p = build2(work / "dd_small.vfa", files, cdc=True, solid=True, chunk_size=1 << 18, coder=3, filt=None)
    out = work / "dd_small_out"; shutil.rmtree(out, ignore_errors=True); open_extract(p, out)
    check("vfa2 dedup: solid, 256 KiB chunks, references into the current buffer and earlier chunks round-trip",
          all((out / pth).read_bytes() == dat for pth, dat in files))

# ---------------------------------------------------------------- the creation window (vfa_create.py)

def t_create(work, fmt):
    import vfa_create as C, vfa2
    d = pathlib.Path(tempfile.mkdtemp(prefix="create-", dir=work)).resolve(); rnd = random.Random(5)
    (d / "one/docs/sub").mkdir(parents=True); (d / "two/docs").mkdir(parents=True)
    (d / "one/docs/a.txt").write_bytes(b"alpha " * 9000); (d / "one/docs/sub/b.bin").write_bytes(rnd.randbytes(70_000))
    (d / "two/docs/c.txt").write_bytes(b"gamma"); (d / "two/note.txt").write_bytes(b"a note")
    if fmt == "vfa2" and not vfa2.NATIVE: skip(f"{fmt} creation window", "no C codec"); return

    items = []
    added = [C.add_path(items, str(d / p)) for p in ("one/docs/sub", "one/docs", "one/docs/a.txt", "two/docs", "two/note.txt", "two/note.txt")]
    check(f"{fmt} creation: a folder replaces what is inside it, repeats are refused, equal names are told apart",
          added == [True, True, False, True, True, False] and [n for _, n in items] == ["docs", "docs (2)", "note.txt"], str(items))
    want = tree(d / "one"); want.update({k.replace("docs/", "docs (2)/", 1): v for k, v in tree(d / "two").items()})

    def run(out, argv, password=None, items=items):
        job = C.Job(str(out), items, argv, password); evs = []
        while not evs or evs[-1][0] == "progress": evs += job.poll(); time.sleep(0.01)
        return evs
    def extracted(arc, *pw):
        o = pathlib.Path(tempfile.mkdtemp(prefix="x-", dir=work))
        return tree(o) if vfa("x", arc, "-o", o, *pw, env={"PW": "pässword"}).returncode == 0 else None

    for level in C.LEVELS:
        for solid in (False, True):
            arc = d / f"{level}{solid}.vfa"
            evs = run(arc, C.create_argv(str(arc), fmt, level, solid, models=True))
            check(f"{fmt} creation: {level}{', solid' if solid else ''}: names are relative, round-trips",
                  evs[-1][0] == "done" and evs[-1][1] == 4 and evs[-1][4] == [] and extracted(arc) == want, str(evs[-1]))
    arc = d / "enc.vfa"; run(arc, C.create_argv(str(arc), fmt, "Normal", encrypt=True), "pässword")
    check(f"{fmt} creation: encrypted, opens with the password only",
          extracted(arc, "--password-env", "PW") == want and vfa("t", arc, expect=None).returncode != 0)

    # the archive being replaced is inside a packed folder; then a failing job and a cancelled one leave it alone
    arc = d / "one/docs/self.vfa"; arc.write_bytes(b"old"); argv = C.create_argv(str(arc), fmt, "Normal")
    evs = run(arc, argv)
    check(f"{fmt} creation: an archive inside the packed folder is left out, with a warning",
          evs[-1][0] == "done" and len(evs[-1][4]) == 1 and extracted(arc) == want, str(evs[-1]))
    before = arc.read_bytes()
    evs = run(arc, argv, items=items + [(str(d / "missing"), "missing")])
    check(f"{fmt} creation: a job that fails says why and keeps the old archive",
          evs[-1][0] == "error" and "missing" in evs[-1][1] and arc.read_bytes() == before, str(evs[-1]))
    # an archive that cannot be replaced: say why, as far as Windows tells
    denied = PermissionError(13, "Access is denied"); in_use = PermissionError(13, "in use"); in_use.winerror = 32
    hint = lambda e, **kw: C.replace_hint(str(arc), e, **{"windows": True, **kw})
    usual = hint(denied); arc.chmod(0o444)
    try:
        check(f"{fmt} creation: only an archive that is read-only is called read-only",
              "read-only" in hint(denied) and "another program" not in hint(denied) and "another program" in usual and "read-only" not in usual
              and "another program" in hint(in_use) and "read-only" not in hint(in_use)
              and hint(OSError(28, "No space left on device")) == hint(denied, windows=False) == "", f"{hint(denied)} {usual} {hint(in_use)}")
        if os.name == "nt":
            evs = run(arc, argv)
            check(f"{fmt} creation: a read-only archive is not replaced, and the message says why",
                  evs[-1][0] == "error" and "read-only" in evs[-1][1] and arc.read_bytes() == before and not list(arc.parent.glob("*.part")), str(evs[-1]))
    finally: arc.chmod(0o644)
    (d / "big.bin").write_bytes(rnd.randbytes(1 << 20) * 64)
    job = C.Job(str(arc), [(str(d / "big.bin"), "big.bin")], C.create_argv(str(arc), fmt, "Maximum")); part = pathlib.Path(job.part)
    while not part.exists() and job.proc.is_alive(): time.sleep(0.01)
    started = part.exists(); job.cancel()
    check(f"{fmt} creation: cancelling stops the process, removes the partial file and keeps the old archive",
          started and not job.proc.is_alive() and arc.read_bytes() == before and not list(arc.parent.glob("*.part")))

    # the window itself
    try: import tkinter as tk; root = tk.Tk()
    except Exception as e: skip(f"{fmt} creation window", f"no display: {e}"); return
    import vfa_viewer
    boxes = []; old = C.messagebox
    class Boxes:
        def __getattr__(self, kind): return lambda title, text, **kw: boxes.append((kind, text)) or True
    C.messagebox = Boxes()
    try:
        app = vfa_viewer.Viewer(root); w = app.on_new([str(d / "one/docs"), str(d / "two/docs")])
        def until(cond, limit=60):
            end = time.time() + limit
            while not cond() and time.time() < end: root.update(); time.sleep(0.01)
            return cond()
        check(f"{fmt} window: lists the items and suggests a name", until(lambda: all(w.sizes.values())) and
              [w.tree.item(i, "text") for i in w.tree.get_children()] == ["docs", "docs (2)"] and w.output.get() == str(d / "one/docs.vfa"))
        w.fmt.set(fmt); w.encrypt.set(True); w.pw.set("pässword"); w.pw2.set("other"); w._refresh(); w.b_go.invoke()
        check(f"{fmt} window: different passwords are refused", w.job is None and boxes and "not the same" in boxes[-1][1])
        if os.name != "nt":                                  # links to a chosen file, and to its folder
            src = d / "two/note.txt"; (d / "alias.vfa").symlink_to(src); (d / "alias_dir").symlink_to(d / "two")
            keep = w.output.get(), w.items; w.items = [(str(src), "note.txt")]; refused = []
            for out in (src, d / "alias.vfa", d / "alias_dir/note.txt"):
                w.output.set(str(out)); w.b_go.invoke(); refused.append(w.job is None and "cannot replace" in boxes[-1][1])
            check(f"{fmt} window: an output that leads to a chosen file is refused", all(refused) and src.read_bytes() == b"a note", str(refused))
            w.output.set(keep[0]); w.items = keep[1]
        w.pw2.set("pässword"); w.b_go.invoke()
        ok = until(lambda: w.made)
        check(f"{fmt} window: creates the archive", ok and w.status.get().startswith("Created docs.vfa"), f"{w.status.get()} {boxes}")
        made = w.made; w.solid.set(True); again = str(w.b_go["text"]); w.made = made; w._refresh()
        check(f"{fmt} window: changing an option afterwards offers Create again", again == "Create" and str(w.b_go["text"]) == "Open archive")
        w.b_go.invoke()
        check(f"{fmt} window: Open archive shows it in the viewer without asking for the password again",
              not w.winfo_exists() and len(app.tree.get_children()) == len(app.archive.entries) > 4)
        app.archive._c.close()
    finally: C.messagebox = old; root.destroy()

# ---------------------------------------------------------------- main

# ================================================================ VFA2: vulp-mesh (binary PLY models)

def mesh_layout(n):
    """The layout that vulpcli.c's mesh_layout makes for any n bytes."""
    w = []; off = 0
    if n >= 15000:
        nv = n // 2 // 28; nf = n // 4 // 195; f = nv * 28; off = f + nf * 195
        w = [1, 3, 4, 1, 1, 3, nv, 0, 28, 1, 2, 3, nv, 12, 28, 1, 4 | 3 << 8, 4, nv, 24, 28, 1, 3, 3, nf, f, 192, 3 | 5 << 8 | 1 << 12, 2, nf * 3, f + 3, 195, 3,
             2 | 1 << 8 | 1 << 14, 3, nf * 3, f + 15, 195, 3, 5, 3, nf * 3, f + 87, 195, 3, 6 | 1 << 8 | 1 << 14, 3, nf * 3, f + 123, 195, 3]
    for size, ty, role in ((16, 1, 0), (16, 8, 0), (2, 2, 0), (8, 0, 7), (16, 0, 9)):
        rows = (n - off) // 3 // size
        if not rows: break
        w += [0, ty << 8 | role, 4 if role == 9 else 2, rows, off, size, 1]; off += rows * size
    return struct.pack(f"<{len(w)}I", *w)

def ply_file(n, big=False, real="float", normals=False, uv=False, colour=False, quads="tri", split=False, wedge=False, faces=True, index="int", count="uchar", extra=False, seed=1, tail=b"", eol="\n"):
    """A PLY model made here: a bumpy sphere of n x 2n cells. quads: tri, quad, or mix (both kinds of face)."""
    import math
    rnd = random.Random(seed); e = ">" if big else "<"; T = {"float": "f", "double": "d", "int": "i", "uint": "I", "ushort": "H", "uchar": "B", "short": "h"}
    V = []; F = []; m = 2 * n; cols = m + 1 if split else m
    for i in range(n + 1):
        for j in range(cols):
            a = math.pi * i / n; b = 2 * math.pi * (j % m) / m; r = 1 + .1 * math.sin(3 * a) * math.cos(2 * b)
            d = (math.sin(a) * math.cos(b), math.sin(a) * math.sin(b), math.cos(a)); row = struct.pack(e + "3" + T[real], *(r * x for x in d))
            if normals: row += struct.pack(e + "3f", *d)
            if uv: row += struct.pack(e + "2f", j / m, i / n)
            if colour: row += bytes((i * 255 // n, j * 255 // cols, rnd.randrange(4), 255))
            if extra: row += struct.pack(e + "hf", i * j % 77, r)
            V.append(row)
    for i in range(n):
        for j in range(m):
            a, b = i * cols + j, i * cols + (j + 1) % cols; q = (a, b, b + cols, a + cols)
            if quads == "quad" or (quads == "mix" and (i + j) % 3): F.append(q)
            else: F += [(q[0], q[1], q[2]), (q[0], q[2], q[3])]
    H = ["ply", f"format binary_{'big' if big else 'little'}_endian 1.0", "comment made by test_vfa.py", f"element vertex {len(V)}", *(f"property {real} {x}" for x in "xyz")]
    if normals: H += [f"property float {x}" for x in ("nx", "ny", "nz")]
    if uv: H += ["property float u", "property float v"]
    if colour: H += [f"property uchar {x}" for x in ("red", "green", "blue", "alpha")]
    if extra: H += ["property short label", "property float quality"]
    out = b"".join(V)
    if faces:
        H.append(f"element face {len(F)}")
        if extra: H.append("property uchar flag")
        H.append(f"property list {count} {index} vertex_indices")
        if wedge: H.append("property list uchar float texcoord")
        for k, f in enumerate(F):
            if extra: out += bytes((k & 3,))
            out += struct.pack(e + T[count], len(f)) + struct.pack(f"{e}{len(f)}{T[index]}", *f)
            if wedge: out += bytes((2 * len(f),)) + struct.pack(f"{e}{2 * len(f)}f", *(x for v in f for x in (v % cols / m, v // cols / n)))
    return eol.join(H + ["end_header", ""]).encode() + out + tail

def t2_ply(work, quick):
    import vfa2 as V2, vulp_ref as R
    try: import _vulp as C
    except ImportError:
        check("vfa2 ply: the _vulp C extension is built", False, "not importable"); return
    rnd = random.Random(77); n = 5 if quick else 9
    # 1. kinds of PLY file, in C and in the reference; what the layout leaves out is small
    cases = {"triangles": {}, "big-endian": dict(big=True, normals=True), "doubles": dict(real="double", normals=True), "everything": dict(normals=True, uv=True, colour=True, extra=True),
             "quads": dict(quads="quad", normals=True), "triangles and quads": dict(quads="mix", normals=True, extra=True), "mixed, big-endian, int counts": dict(quads="mix", big=True, count="int"),
             "split vertices": dict(split=True, normals=True, uv=True), "texture per corner": dict(wedge=True), "texture per corner, quads, big-endian": dict(wedge=True, quads="quad", big=True),
             "points": dict(faces=False, normals=True, colour=True), "u16 numbers": dict(index="ushort", uv=True), "u32 numbers": dict(index="uint"), "CRLF": dict(eol="\r\n"), "bytes at the end": dict(tail=b"extra bytes")}
    files = {k: ply_file(n, **v) for k, v in cases.items()}; bad = []
    small = files["everything"]
    for nm, d in files.items():
        layouts = list(V2._ply_layouts(d)); made = C.mesh_encode(d, layouts[0])
        if made is None: bad.append(f"{nm}: refused"); continue
        if len(made[1]) > 400 + 12 * 4 * n * n * (nm != "triangles"): bad.append(f"{nm}: {len(made[1])} bytes left over")
        for impl in (C, R):
            try:
                if impl.mesh_decode(made[0], layouts[0], made[1], len(d)) != d: bad.append(f"{nm}: {impl.__name__}")
            except ValueError as ex: bad.append(f"{nm}: {impl.__name__}: {ex}")
    check(f"vfa2 ply: C and the reference decode {len(files)} kinds of PLY file exactly", not bad, str(bad[:5]))
    # 2. layouts on any bytes: odd floats, every number type, cubes of equal points, shared edges
    F = lambda *x: struct.pack(f"<{len(x)}f", *x)
    odd = b"".join(struct.pack("<I", rnd.choice((0, 1 << 31, 1, 0x7f800000, 0xff800001, 0x7fffffff, 0x3f800000, 0x00800000, rnd.getrandbits(32)))) for _ in range(1200))
    odd64 = b"".join(struct.pack("<Q", rnd.choice((0, 1 << 63, 1, 0x7ff0000000000000, 0xfff8000000000001, 0x3ff0000000000000, 0x3690000000000000, rnd.getrandbits(64)))) for _ in range(600))
    exact = struct.pack("<600d", *(struct.unpack("<f", struct.pack("<f", rnd.uniform(-9, 9) * (i % 7 > 0)))[0] for i in range(600)))
    ints = rnd.randbytes(3000); steps = b"".join(struct.pack("<q", (i * 1_000_000_007 if i % 50 else -(1 << 62))) for i in range(300))
    def tab(ty, nc, size, n, big=0, role=0): return struct.pack("<7I", 0, role | ty << 8 | big << 12, nc, n, 0, nc * size, 1)
    fan = b"".join(F(rnd.choice((0, 1, -0.0)), rnd.choice((0, 1)), rnd.choice((0, 1, 2))) for _ in range(300)); tri = bytes(rnd.randrange(40) if i % 9 else 7 for i in range(900))
    mesh = struct.pack("<15I", 1, 1, 0, 1, 1, 3, 300, 0, 12, 1, 3, 3, 300, 3600, 0)
    raws = [(odd, tab(0, 3, 4, 400)), (odd, tab(0, 1, 4, 1200, 1)), (odd, tab(0, 3, 4, 400, 0, 2)), (odd64, tab(1, 2, 8, 300)), (odd64, tab(1, 1, 8, 600, 1)), (exact, tab(1, 3, 8, 200)), (steps, tab(8, 1, 8, 300)),
            (fan + tri, mesh), *((ints, tab(ty, nc, s, 3000 // s // nc, big)) for ty, s in ((2, 1), (3, 1), (4, 2), (5, 2), (6, 4), (7, 4), (8, 8)) for nc, big in ((1, 0), (4, 1))), *((ints[:k], mesh_layout(k)) for k in (0, 1, 7, 100))]
    raws.append((bytes(15000 - len(small)) + small if len(small) < 15000 else small[:20000], None)); raws[-1] = (raws[-1][0], mesh_layout(len(raws[-1][0]))); bad = []
    for k, (d, lay) in enumerate(raws):
        made = C.mesh_encode(d, lay)
        if made is None: bad.append((k, "refused")); continue
        for impl in (C, R):
            try:
                if impl.mesh_decode(made[0], lay, made[1], len(d)) != d: bad.append((k, impl.__name__))
            except ValueError as ex: bad.append((k, impl.__name__, str(ex)))
    check(f"vfa2 ply: {len(raws)} layouts over odd floats, all number types and random bytes come back exactly (C and reference)", not bad, str(bad[:5]))
    big = ply_file(24 if quick else 40, normals=True); lay = next(V2._ply_layouts(big)); e, rest = C.mesh_encode(big, lay); lz = len(C.lz_encode(big, 9))
    check(f"vfa2 ply: less than two thirds of vulp-lz -9 on a {len(big):,}-byte mesh ({len(e) + len(rest) + len(lay):,} B vs {lz:,} B)", (len(e) + len(rest) + len(lay)) * 3 < lz * 2 and C.mesh_decode(e, lay, rest, len(big)) == big)
    # 3. wrong layouts and damaged payloads: both decoders accept and refuse the same ones, with the same bytes
    lay = next(V2._ply_layouts(small)); e, rest = C.mesh_encode(small, lay); strict = []
    w = list(struct.unpack(f"<{len(lay) // 4}I", lay))
    def with_(i, v): x = list(w); x[i] = v; return struct.pack(f"<{len(x)}I", *x)
    for a, what in (((e[:-1], lay, rest, len(small)), "truncated"), ((e + b"\0", lay, rest, len(small)), "padded"), ((e, lay, rest, len(small) - 1), "size - 1"), ((e, lay, rest + b"\0", len(small)), "long rest"),
                    ((e, lay, rest[:-1], len(small)), "short rest"), ((b"", b"", b"", 0), "empty"), ((e, lay[:-1], rest, len(small)), "cut layout"), ((e, lay + lay[-28:], rest, len(small)), "an array twice"),
                    ((e, with_(0, 2), rest, len(small)), "unknown group"), ((e, with_(4, 9), rest, len(small)), "unknown role"), ((e, with_(5, 0), rest, len(small)), "no numbers per row"),
                    ((e, with_(6, 0xffffffff), rest, len(small)), "2^32 - 1 rows"), ((e, with_(8, 1), rest, len(small)), "rows that overlap"), ((e, with_(7, len(small)), rest, len(small)), "an array outside"),
                    ((e, lay, rest, (1 << 28) + 1), "2^28 + 1 bytes")):
        for impl in (C, R):
            try: impl.mesh_decode(*a); strict.append(f"{impl.__name__} accepted {what}")
            except ValueError: pass
    check("vfa2 ply: payloads, layouts and rests that do not fit are refused (C and reference)", not strict, str(strict))
    crash = []; disagree = []; stats = {"refused": 0, "identical": 0, "different": 0}; tiny = []
    for kw in (dict(normals=True, colour=True), dict(quads="mix", uv=True), dict(wedge=True), dict(split=True, real="double", normals=True)):
        d = ply_file(3, **kw); l = next(V2._ply_layouts(d)); tiny.append((d, l, *C.mesh_encode(d, l)))
    for it in range(150 if quick else 900):
        d, l, e, rest = tiny[it % len(tiny)]; res = []
        if it % 3: m, how = mutate(e, rnd)
        else: k = rnd.randrange(len(l)); m = e; l = l[:k] + bytes((rnd.randrange(256) if it % 2 else rnd.randrange(8),)) + l[k + 1:]; how = f"layout byte {k}"
        for impl in (C, R):
            try: out = impl.mesh_decode(m, l, rest, len(d)); res.append(out); stats["identical" if out == d else "different"] += 1
            except ValueError: res.append(None); stats["refused"] += 1
            except Exception as ex: crash.append((impl.__name__, how, repr(ex))); res.append(None)
        if res[0] != res[1]: disagree.append((it, how))
    check(f"vfa2 ply: corrupted payloads and layouts never crash either decoder {stats}", not crash, str(crash[:3]))
    check("vfa2 ply: C and reference decoders agree on corrupted payloads and layouts (accept/refuse and bytes)", not disagree, str(disagree[:5]))
    # 4. the archive: who gets vulp-mesh, every mode round-trips, same bytes for any thread count
    top = work / "ply_src"; shutil.rmtree(top, ignore_errors=True); d = top / "m"; d.mkdir(parents=True)
    big = ply_file(16, normals=True, seed=5); mid = ply_file(7, uv=True, seed=6); assert len(big) > 20_000 and 4096 < len(mid) < 1 << 14
    wrong = mid.replace(b"vertex_indices\nend", b"vertex_indices\nend", 1); at = wrong.index(b"end_header\n") + 11 + 20 * 8 * 14 + 1; wrong = wrong[:at] + b"\xff" * 4 + wrong[at + 4:]
    files = {"a_ball.ply": big, "b_note.txt": b"not a mesh\n" * 900, "c_copy.ply": big, "d_big.PLY": ply_file(18, big=True, colour=True, quads="mix"), "e_mid.ply": mid, "f_text.ply": b"ply\nformat ascii 1.0\nelement vertex 900\nproperty float x\nend_header\n" + b"0.5\n" * 1200,
             "g_index.ply": wrong, "h_cut.ply": ply_file(17, normals=True, uv=True)[:-5000], "i_tiny.ply": ply_file(3), "j_head.ply": b"ply\nformat binary_little_endian 1.0\nelement vertex 99999999999\nproperty float x\nproperty list uchar\nend_header\n" + bytes(9000), "k_empty.ply": b"", "l_mesh.bin": ply_file(7, uv=True, extra=True)}
    for nm, b in files.items(): (d / nm).write_bytes(b)
    def coder_of(arc):
        with vx.open_container(str(arc)) as c:
            c.unlock(None); return {e["path"].split("/")[-1]: {c.chunks[x[0]][3] for x in e["extents"]} for e in c.entries}
    S = V2.CODER_MESH; want = {"a_ball.ply", "c_copy.ply", "d_big.PLY", "e_mid.ply", "g_index.ply"}
    for label, flags, names in (("--method cm", ["--method", "cm"], want), ("--ply on", ["--ply", "on"], want), ("--ply on --solid", ["--ply", "on", "--solid"], want - {"e_mid.ply", "g_index.ply"}),
                                ("--ply on, 16 KiB chunks", ["--ply", "on", "--chunk-exp", "14"], {"e_mid.ply", "g_index.ply"}), ("--ply on --no-dedup", ["--ply", "on", "--no-dedup"], want),
                                ("default", [], set()), ("--method cm --ply off", ["--method", "cm", "--ply", "off"], set())):
        arc = work / "ply.vfa"; r = vfa("c", arc, "m", "--format", "vfa2", "--threads", "1", *flags, cwd=top)
        if not check(f"vfa2 ply: 'vfa c {label}' creates an archive", r.returncode == 0, r.stderr[-300:]): continue
        by = coder_of(arc)
        check(f"vfa2 ply: {label}: vulp-mesh is used for {len(names)} of the files", {k for k, v in by.items() if S in v} == names, str(by))
        ok, why = extract_cmp(arc, d, work); check(f"vfa2 ply: {label}: 'vfa t' passes, extracts byte-identically", ok and vfa("t", arc).returncode == 0, why)
        if names:
            arc2 = work / "ply2.vfa"; vfa("c", arc2, "m", "--format", "vfa2", "--threads", "4", *flags, cwd=top)
            check(f"vfa2 ply: {label}: 4 threads write the same bytes", arc.read_bytes() == arc2.read_bytes())
    p = build2(work / "ply_enc.vfa", [("z/a.ply", big)], coder=V2.CODER_LZ, filt=None, ply=True, password=b"pw", kdf=(1, 8192, 1))
    with vx.open_container(str(p)) as c:
        c.unlock("pw"); check("vfa2 ply: encrypted archive", [x[3] for x in c.chunks] == [S] and b"".join(bytes(x) for x in c.iter_entry(next(e for e in c.entries if e["size"]))) == big)
    # damaged archives with vulp-mesh chunks: refused with a VFAError, or the damage did not matter; the same for payloads
    src3 = {"z/a.ply": mid, "z/b.txt": b"hello " * 300}; res = {"refused": 0, "identical": 0}; bad = []
    p = build2(work / "ply_dmg.vfa", list(src3.items()), coder=V2.CODER_LZ, filt=None, ply=True); arc_b = p.read_bytes(); q = work / "ply_dmg2.vfa"
    for k in range(200 if quick else 1000):
        m, how = mutate(arc_b, rnd); q.write_bytes(m)
        try:
            with vx.open_container(str(q)) as c:
                c.unlock(None); same = all(b"".join(bytes(x) for x in c.iter_entry(e)) == src3[e["path"]] for e in c.entries if e["entry_type"] == vx.ET_FILE)
            res["identical"] += same
            if not same: bad.append((how, "wrong output"))
        except vx.VFAError: res["refused"] += 1
        except Exception as ex: bad.append((how, repr(ex)))
    cp, pay = V2._encode_ply_chunk(mid, V2.CODER_LZ, None, 5)[3:5]
    for k in range(200 if quick else 1000):
        m, how = mutate(pay, rnd) if k % 2 else (pay[:k % 40] + bytes((rnd.randrange(256),)) + pay[k % 40 + 1:], "head")
        try: V2._mesh_decode(cp, m, len(mid))
        except vx.VFAError: res["refused"] += 1
        except Exception as ex: bad.append((how, repr(ex)))
    check(f"vfa2 ply: damaged archives and payloads are refused cleanly, never wrong {res}", not bad and res["refused"], str(bad[:4]))
    # odd headers: whatever they say, the file is stored exactly
    head = b"ply\nformat binary_little_endian 1.0\n"; bad = []
    odd = {"400 properties, one row": head + b"element t 1\n" + b"property char a\nproperty uchar b\n" * 200 + b"end_header\n" + bytes(400)}
    for a in (b"-5", b"4294967296", b"99999999999", b"x"):
        for k, w in enumerate((b"element vertex ", b"element face ")):
            i = mid.index(w) + len(w); odd[f"{a} {w}"] = mid[:i] + a + mid[mid.index(b"\n", i):]
    e = mid.index(b"end_header"); lines = mid[:e].split(b"\n")[:-1]                  # every line cut short after every word
    for i in range(1, len(lines)):
        w = lines[i].split()
        for k in range(len(w)): odd[f"line {i}, {k} words"] = b"\n".join(lines[:i] + [b" ".join(w[:k])] + lines[i + 1:]) + b"\n" + mid[e:]
    for nm, x in odd.items():
        try:
            fid, _, cid, cp, pay, _ = V2._encode_ply_chunk(x, V2.CODER_LZ, None, 5)
            if cid == S and V2._mesh_decode(cp, pay, len(x)) != x: bad.append(nm)
        except Exception as ex: bad.append((nm, repr(ex)))
    check(f"vfa2 ply: {len(odd)} files with odd headers are packed without an error", not bad, str(bad[:4]))
    # the worker count allows for a large PLY file; appending, the pure-Python fallback, and refusals by name
    import vfa as V
    large = work / "ply_large.ply"
    with open(large, "wb") as fh: fh.write(mid[:300]); fh.truncate(40 << 20)
    a = V.build_argparser().parse_args(["c", "x.vfa", "y", "--format", "vfa2", "--ply", "on", "--threads", "8", "--max-ram-mib", "2400"])
    n1, n2 = (V._v2_workers(a, list(V.iter_tree([str(x)])), V2.CODER_LZ, 1 << 26) for x in (large, d / "a_ball.ply")); large.unlink()
    check("vfa2 ply: the memory budget covers the largest PLY file", n1 < n2 and (n1 == 1 or n1 * ((128 << 20) + V2.mesh_model_bytes(40 << 20, 0)) <= 2400 << 20), f"{n1}, {n2} workers")
    with vx.open_container(str(work / "ply_dmg.vfa")) as c:
        c.unlock(None); check("vfa2 ply: so does the one for unpacking", c._decode_unit_bytes(set()) >= V2.mesh_model_bytes(len(mid)) + 2 * len(mid))
    plain = work / "ply_app.vfa"; vfa("c", plain, "m/b_note.txt", "--format", "vfa2", cwd=top); vfa("a", plain, "m/d_big.PLY", "--ply", "on", cwd=top)
    by = coder_of(plain); check("vfa2 ply: 'vfa a --ply on' appends a PLY chunk to an ordinary archive", by["d_big.PLY"] == {S} and by["b_note.txt"] == {V2.CODER_LZ}, str(by))
    p = build2(work / "ply_ref.vfa", [("z/a.ply", mid)], coder=V2.CODER_LZ, filt=None, ply=True); saved = V2._native; V2._native = R
    try:
        out = work / "ply_ref_out"; shutil.rmtree(out, ignore_errors=True); open_extract(p, out)
        check("vfa2 ply: the pure-Python reference extracts a C-encoded archive", (out / "z/a.ply").read_bytes() == mid)
    finally: V2._native = saved
    saved = V2.CODERS.pop(S)
    try:
        try: open_extract(p, work / "ply_old_out"); check("vfa2 refuse: a reader without vulp-mesh names the coder", False, "accepted")
        except vx.VFAError as ex: check("vfa2 refuse: a reader without vulp-mesh names the coder", "coder id 7" in str(ex), str(ex))
    finally: V2.CODERS[S] = saved
    for params, what in ((b"", "0 bytes"), (b"\x02", "model 2"), (b"\x01\0", "2 bytes")):
        try: V2._mesh_decode(params, pay, len(mid)); check(f"vfa2 ply: params {what} refused", False, "accepted")
        except vx.VFAError as ex: check(f"vfa2 ply: params {what} refused with a reason ({str(ex)[:60]})", "parameters" in str(ex) or "model" in str(ex), str(ex))
    for argv, why in ((["--format", "vfa2", "--method", "tans", "--ply", "on"], "--ply on needs"), (["--format", "vfa1", "--ply", "on"], "--format vfa2 only")):
        r = vfa("c", work / "ply_no.vfa", "m/b_note.txt", *argv, cwd=top, expect=None)
        check(f"vfa2 ply: '{' '.join(argv)}' is refused", r.returncode != 0 and why in r.stderr + r.stdout, r.stderr[-200:])

def fbx_file(n, ver=7400, quads="tri", real=True, level=1, smooth=True, vertex=False, tangents=False, colour=False, curves=0, seed=1, blob=b"", tail=True):
    """A binary FBX file with a wavy surface of n by n squares: quads is tri, quad or mix; real: f64 numbers that are not f32;
    level: zlib level of arrays over 128 bytes (0: none packed); smooth: one normal per point, else per face; vertex: normals
    per vertex, else per corner."""
    import math, zlib, _vulp
    rnd = random.Random(seed); N = n + 1; big = ver >= 7500; norm = lambda v: (lambda l: tuple(x / l for x in v))(math.sqrt(sum(x * x for x in v)) or 1.0)
    f32 = lambda v: v if real else [struct.unpack("<f", struct.pack("<f", x))[0] for x in v]
    V = [(x + 0.1 * math.sin(y), y * 1.1, 2 * math.sin(x * 0.7) * math.cos(y * 0.5) + rnd.random() * 0.01) for y in range(N) for x in range(N)]
    F = []
    for y in range(n):
        for x in range(n):
            a = y * N + x; q = (a, a + 1, a + N + 1, a + N)
            if quads == "quad" or (quads == "mix" and (x + y) % 3): F.append(q)
            else: F += [(q[0], q[1], q[2]), (q[0], q[2], q[3])]
    def cross(u, v): return (u[1] * v[2] - u[2] * v[1], u[2] * v[0] - u[0] * v[2], u[0] * v[1] - u[1] * v[0])
    fn = [norm(cross([b - a for a, b in zip(V[f[0]], V[f[1]])], [b - a for a, b in zip(V[f[0]], V[f[2]])])) for f in F]
    acc = [[0.0] * 3 for _ in V]
    for f, m in zip(F, fn):
        for v in f: acc[v] = [a + b for a, b in zip(acc[v], m)]
    vn = [norm(a) for a in acc]; corner = [v for f in F for v in f]; cn = [vn[v] if smooth else m for f, m in zip(F, fn) for v in f]
    uv = sorted({(round(V[v][0] / n, 4), round(V[v][1] / n, 4)) for v in corner}); at = {k: i for i, k in enumerate(uv)}
    ui = [at[round(V[v][0] / n, 4), round(V[v][1] / n, 4)] for v in corner]; seen = set(); edges = []; c = 0
    for f in F:
        for j, v in enumerate(f):
            k = frozenset((v, f[(j + 1) % len(f)]))
            if k not in seen: seen.add(k); edges.append(c + j)
        c += len(f)
    def arr(kind, v):
        b = struct.pack(f"<{len(v)}{dict(f='f', d='d', i='i', l='q')[kind]}", *v); z = b
        if level and len(b) >= 128: z = HEADS[level] + c_deflated(_vulp, b, level) + zlib.adler32(b).to_bytes(4, "big")
        return kind.encode() + struct.pack("<III", len(v), z is not b, len(z)) + z
    HEADS = {1: b"\x78\x01", 6: b"\x78\x9c", 9: b"\x78\xda", 0: b""}
    def text(s): return b"S" + struct.pack("<I", len(s)) + s.encode()
    def num(k): return b"L" + struct.pack("<q", k)
    def node(name, props=(), kids=()):
        def make(p):
            h = 25 if big else 13; body = b"".join(props); q = p + h + len(name) + len(body); out = []
            for k in kids: b = k(q); out.append(b); q += len(b)
            if kids: out.append(bytes(h)); q += h
            return struct.pack("<QQQB" if big else "<IIIB", q, len(props), len(body), len(name)) + name.encode() + body + b"".join(out)
        return make
    flat = lambda rows: f32([x for v in rows for x in v]); I = lambda k: b"I" + struct.pack("<i", k)
    def layer(name, *kids): return node("LayerElement" + name, [I(0)], [node("Version", [I(101)]), node("MappingInformationType", [text("ByPolygonVertex")]), *kids])
    geo = [node("Vertices", [arr("d", flat(V))]), node("PolygonVertexIndex", [arr("i", [~v if j == len(f) - 1 else v for f in F for j, v in enumerate(f)])]), node("Edges", [arr("i", edges)]),
           layer("Normal", node("Normals", [arr("d", flat(vn if vertex else cn))]), node("NormalsW", [arr("d", [1.0] * len(corner))]))]
    if tangents:
        T = [norm([(x == 0) - m[0] * m[x] for x in range(3)]) for m in cn]; B = [cross(m, k) for m, k in zip(cn, T)]
        geo += [layer("Binormal", node("Binormals", [arr("d", flat(B))])), layer("Tangent", node("Tangents", [arr("d", flat(T))]))]
    if colour: geo.append(layer("Color", node("Colors", [arr("d", [0.5, 0.25, 1.0, 1.0] * 2)]), node("ColorIndex", [arr("i", [k // 5 % 2 for k in range(len(corner))])])))
    geo += [layer("UV", node("UV", [arr("d", flat(uv))]), node("UVIndex", [arr("i", ui)])), layer("Material", node("Materials", [arr("i", [0] * len(F))]))]
    objs = [node("Geometry", [num(1000), text("Mesh\0\1Geometry"), text("Mesh")], geo), node("Model", [num(2000), text("Model"), text("Mesh")], [node("Shading", [b"C\1"])])]
    if blob: objs.append(node("Video", [num(3000)], [node("Content", [b"R" + struct.pack("<I", len(blob)) + blob])]))
    for k in range(curves):
        keys = 20 + k % 3 * 10; a = rnd.random()
        objs.append(node("AnimationCurve", [num(5000 + k), text("AnimCurve")], [node("KeyTime", [arr("l", [j * 1539538600 for j in range(keys)])]),
                    node("KeyValueFloat", [arr("f", [90 * math.sin(a + j * 0.1) for j in range(keys)])]), node("KeyAttrFlags", [arr("i", [24840])]), node("KeyAttrDataFloat", [arr("f", [0.0, 0.0, 9.4, 0.0])])]))
    out = b"Kaydara FBX Binary  \0\x1a\0" + struct.pack("<I", ver)
    for k in (node("FBXHeaderExtension", [], [node("FBXVersion", [I(ver)]), node("Creator", [text("test_vfa.py")])]), node("Objects", [], objs),
              node("Connections", [], [node("C", [text("OO"), num(5000 + k), num(2000)]) for k in range(curves + 2)])): out += k(len(out))
    return out + bytes(25 if big else 13) + (bytes(range(16)) + bytes(120) + b"\xf8\x5a\x8c\x6a" if tail else b"")

def t2_fbx(work, quick):
    import vfa2 as V2, vulp_ref as R
    try: import _vulp as C
    except ImportError:
        check("vfa2 fbx: the _vulp C extension is built", False, "not importable"); return
    rnd = random.Random(88); n = 4 if quick else 8; S = V2.CODER_SCENE
    def with_ref(f):                                       # with the reference decoders in place of the C ones
        saved = V2._native; V2._native = R
        try: return f()
        finally: V2._native = saved
    # 1. kinds of FBX file, in C and in the reference; nearly all arrays are described
    cases = {"plain": {}, "version 7500": dict(ver=7500, quads="quad"), "triangles and quads": dict(quads="mix", real=False), "f32 numbers": dict(real=False, tangents=True), "tangents": dict(tangents=True, quads="mix"),
             "normals per face": dict(smooth=False), "normals per vertex": dict(vertex=True, colour=True), "nothing packed": dict(level=0, tangents=True), "zlib level 6": dict(level=6), "zlib level 9": dict(level=9, colour=True),
             "animation": dict(curves=12), "a picture inside": dict(blob=rnd.randbytes(3000)), "no footer": dict(tail=False)}
    files = {k: fbx_file(n, **v) for k, v in cases.items()}; bad = []; made = {}
    for nm, d in files.items():
        arrays, places, plain, flags = V2._fbx_split(d); meshes = list(V2._fbx_meshes(arrays)); image, layout, table = V2._fbx_image(d, arrays, places, plain, meshes)
        if flags != 1 or len(meshes) != 1 or V2._fbx_sizes(plain, True) != d: bad.append(f"{nm}: flags {flags}, {len(meshes)} meshes")
        m = C.mesh_encode(image, layout)
        if m is None: bad.append(f"{nm}: refused"); continue
        made[nm] = (image, layout, *m)
        x = V2._encode_fbx_chunk(d, V2.CODER_LZ, None, 5)
        if x[2] != S: bad.append(f"{nm}: {x[5]}"); continue
        for label, f in (("C", lambda g: g()), ("reference", with_ref)):
            try:
                if f(lambda: V2._scene_decode(x[3], x[4], len(d))) != d: bad.append(f"{nm}: {label}: wrong bytes")
            except vx.VFAError as ex: bad.append(f"{nm}: {label}: {ex}")
    check(f"vfa2 fbx: C and the reference decode {len(files)} kinds of FBX file exactly", not bad, str(bad[:5]))
    big = fbx_file(20 if quick else 40, quads="mix"); x = V2._encode_fbx_chunk(big, V2.CODER_LZ, None, 9); lz = len(C.lz_encode(big, 9))
    check(f"vfa2 fbx: less than two thirds of vulp-lz -9 on a {len(big):,}-byte mesh ({len(x[4]):,} B vs {lz:,} B)", x[2] == S and len(x[4]) * 3 < lz * 2)
    # 2. damaged payloads and layouts: both decoders accept and refuse the same ones, with the same bytes
    crash = []; disagree = []; stats = {"refused": 0, "identical": 0, "different": 0}; tiny = []
    for kw in (dict(tangents=True, quads="mix"), dict(vertex=True, colour=True), dict(smooth=False, real=False, curves=2)):
        d = fbx_file(2, **kw); a, pl, pn, _ = V2._fbx_split(d); image, layout, _ = V2._fbx_image(d, a, pl, pn, list(V2._fbx_meshes(a))); tiny.append((image, layout, *C.mesh_encode(image, layout)))
    for it in range(150 if quick else 900):
        d, l, e, rest = tiny[it % len(tiny)]; res = []
        if it % 3: m, how = mutate(e, rnd)
        else: k = rnd.randrange(len(l)); m = e; l = l[:k] + bytes((rnd.randrange(256) if it % 2 else rnd.randrange(9),)) + l[k + 1:]; how = f"layout byte {k}"
        for impl in (C, R):
            try: out = impl.mesh_decode(m, l, rest, len(d)); res.append(out); stats["identical" if out == d else "different"] += 1
            except ValueError: res.append(None); stats["refused"] += 1
            except Exception as ex: crash.append((impl.__name__, how, repr(ex))); res.append(None)
        if res[0] != res[1]: disagree.append((it, how))
    check(f"vfa2 fbx: corrupted payloads and layouts never crash either decoder {stats}", not crash, str(crash[:3]))
    check("vfa2 fbx: C and reference decoders agree on corrupted payloads and layouts (accept/refuse and bytes)", not disagree, str(disagree[:5]))
    # 3. the archive: who gets vulp-scene, every mode round-trips, same bytes for any thread count
    top = work / "fbx_src"; shutil.rmtree(top, ignore_errors=True); d = top / "m"; d.mkdir(parents=True)
    big = fbx_file(14, tangents=True, seed=5); mid = fbx_file(5, seed=6, curves=3); assert len(big) > 20_000 and 4096 < len(mid) < 1 << 14, (len(big), len(mid))
    wrong = fbx_file(7, level=0); k = wrong.index(b"PolygonVertexIndex") + 31; wrong = wrong[:k] + b"\xff\xff\xff\x7f" + wrong[k + 4:]
    files = {"a_wave.fbx": big, "b_note.txt": b"not a mesh\n" * 900, "c_copy.fbx": big, "d_big.FBX": fbx_file(12, ver=7500, quads="quad", curves=20), "e_mid.fbx": mid, "f_text.fbx": b"; FBX 7.4.0 project file\n" + b"Vertices: *3 { a: 1,2,3 }\n" * 300,
             "g_index.fbx": wrong, "h_cut.fbx": big[:-9000], "i_tiny.fbx": fbx_file(1), "j_head.fbx": b"Kaydara FBX Binary  \0\x1a\0" + struct.pack("<I", 7400) + b"\xff" * 9000, "k_empty.fbx": b"", "l_wave.bin": fbx_file(6)}
    for nm, b in files.items(): (d / nm).write_bytes(b)
    def coder_of(arc):
        with vx.open_container(str(arc)) as c:
            c.unlock(None); return {e["path"].split("/")[-1]: {c.chunks[x[0]][3] for x in e["extents"]} for e in c.entries}
    want = {"a_wave.fbx", "c_copy.fbx", "d_big.FBX", "e_mid.fbx"}; small = {k for k in want if len(files[k]) < 1 << 14}
    for label, flags, names in (("--method cm", ["--method", "cm"], want), ("--fbx on", ["--fbx", "on"], want), ("--fbx on --solid", ["--fbx", "on", "--solid"], want - small),
                                ("--fbx on, 16 KiB chunks", ["--fbx", "on", "--chunk-exp", "14"], small), ("--fbx on --no-dedup", ["--fbx", "on", "--no-dedup"], want),
                                ("default", [], set()), ("--method cm --fbx off", ["--method", "cm", "--fbx", "off"], set())):
        arc = work / "fbx.vfa"; r = vfa("c", arc, "m", "--format", "vfa2", "--threads", "1", *flags, cwd=top)
        if not check(f"vfa2 fbx: 'vfa c {label}' creates an archive", r.returncode == 0, r.stderr[-300:]): continue
        by = coder_of(arc)
        check(f"vfa2 fbx: {label}: vulp-scene is used for {len(names)} of the files", {k for k, v in by.items() if S in v} == names, str(by))
        ok, why = extract_cmp(arc, d, work); check(f"vfa2 fbx: {label}: 'vfa t' passes, extracts byte-identically", ok and vfa("t", arc).returncode == 0, why)
        if names:
            arc2 = work / "fbx2.vfa"; vfa("c", arc2, "m", "--format", "vfa2", "--threads", "4", *flags, cwd=top)
            check(f"vfa2 fbx: {label}: 4 threads write the same bytes", arc.read_bytes() == arc2.read_bytes())
    p = build2(work / "fbx_enc.vfa", [("z/a.fbx", big)], coder=V2.CODER_LZ, filt=None, fbx=True, password=b"pw", kdf=(1, 8192, 1))
    with vx.open_container(str(p)) as c:
        c.unlock("pw"); check("vfa2 fbx: encrypted archive", [x[3] for x in c.chunks] == [S] and b"".join(bytes(x) for x in c.iter_entry(next(e for e in c.entries if e["size"]))) == big)
    # damaged archives and payloads: refused with a VFAError, or the damage did not matter
    src3 = {"z/a.fbx": mid, "z/b.txt": b"hello " * 300}; res = {"refused": 0, "identical": 0}; bad = []
    p = build2(work / "fbx_dmg.vfa", list(src3.items()), coder=V2.CODER_LZ, filt=None, fbx=True); arc_b = p.read_bytes(); q = work / "fbx_dmg2.vfa"
    for k in range(200 if quick else 1000):
        m, how = mutate(arc_b, rnd); q.write_bytes(m)
        try:
            with vx.open_container(str(q)) as c:
                c.unlock(None); same = all(b"".join(bytes(x) for x in c.iter_entry(e)) == src3[e["path"]] for e in c.entries if e["entry_type"] == vx.ET_FILE)
            res["identical"] += same
            if not same: bad.append((how, "wrong output"))
        except vx.VFAError: res["refused"] += 1
        except Exception as ex: bad.append((how, repr(ex)))
    cp, pay = V2._encode_fbx_chunk(mid, V2.CODER_LZ, None, 5)[3:5]; head = V2.SCENE_HEAD.size; nimage, nrest, nlay, count, _ = V2.SCENE_HEAD.unpack_from(pay)
    info, pos = V2._mf_stream(memoryview(pay), head, nrest + nlay + count * V2.SCENE_PART, False)
    def remade(info, *h): return V2.SCENE_HEAD.pack(*h) + V2.MF_STREAM.pack(0, 0, len(info)) + info + pay[pos:]
    assert V2._scene_decode(cp, remade(info, nimage, nrest, nlay, count, 1), len(mid)) == mid
    for k in range(400 if quick else 3000):                # the last half: the table of parts and the rest, past the outer coder
        if k % 4 == 0: m, how = mutate(pay, rnd)
        elif k % 4 == 1: m = pay[:k % head] + bytes((rnd.randrange(256),)) + pay[k % head + 1:]; how = "head"
        else:
            i = rnd.randrange(nrest + nlay, len(info)) if k % 4 == 2 else rnd.randrange(nrest); m = remade(info[:i] + bytes((rnd.randrange(256),)) + info[i + 1:], nimage, nrest, nlay, count, 1); how = f"info {i}"
        try: V2._scene_decode(cp, m, len(mid))
        except vx.VFAError: res["refused"] += 1
        except Exception as ex: bad.append((how, repr(ex)))
    check(f"vfa2 fbx: damaged archives and payloads are refused cleanly, never wrong {res}", not bad and res["refused"], str(bad[:4]))
    # damaged FBX files are packed without an error, whatever they say
    bad = []; kept = 0; flat = fbx_file(2, level=0, colour=True, curves=2)
    for k in range(400 if quick else 3000):
        x, how = mutate((mid, flat)[k % 2], rnd)
        if k % 3 == 0: i = rnd.randrange(23, 400); x = mid[:i] + bytes((rnd.randrange(256),)) + mid[i + 1:]; how = f"byte {i}"
        try:
            _, _, cid, cp2, pay2, _ = V2._encode_fbx_chunk(x, V2.CODER_LZ, None, 1); kept += cid == S
            if cid == S and V2._scene_decode(cp2, pay2, len(x)) != x: bad.append((how, "wrong bytes"))
        except Exception as ex: bad.append((how, repr(ex)))
    check(f"vfa2 fbx: damaged FBX files are packed without an error and come back exactly ({kept} with vulp-scene)", not bad and kept, str(bad[:4]))
    # a file that unpacks to too much; memory; appending; the pure-Python fallback; refusals by name
    x = fbx_file(5, colour=True); arrays = V2._fbx_split(x)[0]
    check("vfa2 fbx: the writer leaves no more room than the reader allows", sum(a[5] for a in arrays) <= V2.scene_limit(len(x)) and V2.scene_limit(1 << 28) == V2.MESH_MAXRAW)
    for what, h in (("image", (V2.scene_limit(len(mid)) + 1, nrest, nlay, count, 1)), ("number of parts", (nimage, nrest, nlay, len(mid), 1)), ("flag", (nimage, nrest, nlay, count, 2))):
        try: V2._scene_decode(cp, remade(info, *h), len(mid)); check(f"vfa2 fbx: an {what} that is out of range is refused", False, "accepted")
        except vx.VFAError as ex: check(f"vfa2 fbx: bad {what} refused ({ex})", "too much" in str(ex) or "flags" in str(ex), str(ex))
    import vfa as V
    large = work / "fbx_large.fbx"
    with open(large, "wb") as fh: fh.write(mid[:300]); fh.truncate(20 << 20)
    a = V.build_argparser().parse_args(["c", "x.vfa", "y", "--format", "vfa2", "--fbx", "on", "--threads", "8", "--max-ram-mib", "6000"])
    n1, n2 = (V._v2_workers(a, list(V.iter_tree([str(x)])), V2.CODER_LZ, 1 << 26) for x in (large, d / "a_wave.fbx")); large.unlink()
    check("vfa2 fbx: the memory budget covers the largest FBX file", n1 < n2 and (n1 == 1 or n1 * ((128 << 20) + V2.scene_model_bytes(20 << 20, 0)) <= 6000 << 20), f"{n1}, {n2} workers")
    with vx.open_container(str(p)) as c: c.unlock(None); check("vfa2 fbx: so does the one for unpacking", c._decode_unit_bytes(set()) >= V2.scene_model_bytes(len(mid)) + 2 * len(mid))
    plain = work / "fbx_app.vfa"; vfa("c", plain, "m/b_note.txt", "--format", "vfa2", cwd=top); vfa("a", plain, "m/d_big.FBX", "--fbx", "on", cwd=top)
    by = coder_of(plain); check("vfa2 fbx: 'vfa a --fbx on' appends an FBX chunk to an ordinary archive", by["d_big.FBX"] == {S} and by["b_note.txt"] == {V2.CODER_LZ}, str(by))
    out = work / "fbx_ref_out"; shutil.rmtree(out, ignore_errors=True); with_ref(lambda: open_extract(p, out))
    check("vfa2 fbx: the pure-Python reference extracts a C-encoded archive", (out / "z/a.fbx").read_bytes() == mid)
    saved = V2.CODERS.pop(S)
    try:
        try: open_extract(p, work / "fbx_old_out"); check("vfa2 refuse: a reader without vulp-scene names the coder", False, "accepted")
        except vx.VFAError as ex: check("vfa2 refuse: a reader without vulp-scene names the coder", "coder id 8" in str(ex), str(ex))
    finally: V2.CODERS[S] = saved
    for params, what in ((b"", "0 bytes"), (b"\x03", "model 3"), (b"\x01\0", "2 bytes")):
        try: V2._scene_decode(params, pay, len(mid)); check(f"vfa2 fbx: params {what} refused", False, "accepted")
        except vx.VFAError as ex: check(f"vfa2 fbx: params {what} refused with a reason ({str(ex)[:60]})", "parameters" in str(ex) or "model" in str(ex), str(ex))
    for argv, why in ((["--format", "vfa2", "--method", "tans", "--fbx", "on"], "--fbx on needs"), (["--format", "vfa1", "--fbx", "on"], "--format vfa2 only")):
        r = vfa("c", work / "fbx_no.vfa", "m/b_note.txt", *argv, cwd=top, expect=None)
        check(f"vfa2 fbx: '{' '.join(argv)}' is refused", r.returncode != 0 and why in r.stderr + r.stdout, r.stderr[-200:])

def glb_join(doc, data, pad=b" "):
    j = doc if isinstance(doc, bytes) else json.dumps(doc, separators=(",", ":")).encode(); j += pad * (-len(j) % 4)
    return b"glTF" + struct.pack("<III", 2, 28 + len(j) + len(data), len(j)) + b"JSON" + j + struct.pack("<I", len(data)) + b"BIN\0" + data

def glb_file(n, index="H", interleave=False, prims=1, indexed=True, tangents=False, colour=None, skin=False, morph=False, bones=0, keys=40, picture=b"", edit=None, seed=1):
    """A GLB file with a wavy surface of n by n squares: index is the type of the vertex numbers (B, H, I; None: no faces),
    prims the number of parts that share the vertices, bones that of animated bones; edit changes the JSON part."""
    import math
    rnd = random.Random(seed); N = n + 1; norm = lambda v: (lambda l: tuple(x / l for x in v))(math.sqrt(sum(x * x for x in v)) or 1.0); R = range(N * N)
    P = [(x + 0.1 * math.sin(y), y * 1.1, 2 * math.sin(x * 0.7) * math.cos(y * 0.5) + rnd.random() * 0.01) for y in range(N) for x in range(N)]
    M = [norm((-1.4 * math.cos(x * 0.7) * math.cos(y * 0.5), math.sin(x * 0.7) * math.sin(y * 0.5), 1.0)) for y in range(N) for x in range(N)]
    F = [v for y in range(n) for x in range(n) for a in (y * N + x,) for v in (a, a + 1, a + N + 1, a, a + N + 1, a + N)]
    attr = {"POSITION": ("f", 3, P), "NORMAL": ("f", 3, M), "TEXCOORD_0": ("f", 2, [(round(p[0] / n, 4), round(p[1] / n, 4)) for p in P])}
    if tangents: attr["TANGENT"] = ("f", 4, [(*norm((1 - m[0] * m[0], -m[0] * m[1], -m[0] * m[2])), 1.0) for m in M])
    if colour: attr["COLOR_0"] = (colour, 4, [((v % 7) / 8 if colour == "f" else v % 7 * 30,) * 3 + (1.0 if colour == "f" else 255,) for v in R])
    if skin: attr["JOINTS_0"] = ("B", 4, [(v // N, v // N + 1, 0, 0) for v in R]); attr["WEIGHTS_0"] = ("f", 4, [(w, 1 - w, 0.0, 0.0) for v in R for w in (v % N / N,)])
    data = bytearray(); views = []; acc = []; codes = {"b": 5120, "B": 5121, "h": 5122, "H": 5123, "I": 5125, "f": 5126}; kinds = {1: "SCALAR", 2: "VEC2", 3: "VEC3", 4: "VEC4"}
    def put(ty, nc, rows):
        data.extend(bytes(-len(data) % 4)); views.append({"buffer": 0, "byteOffset": len(data)}); acc.append({"bufferView": len(views) - 1, "componentType": codes[ty], "count": len(rows), "type": kinds[nc]})
        for row in rows: data.extend(struct.pack(f"<{nc}{ty}", *row))
        views[-1]["byteLength"] = len(data) - views[-1]["byteOffset"]; return len(acc) - 1
    if interleave:
        sizes = [struct.calcsize(f"<{nc}{ty}") for ty, nc, _ in attr.values()]; views.append({"buffer": 0, "byteOffset": 0, "byteStride": sum(sizes), "byteLength": sum(sizes) * len(P)})
        for k, (ty, nc, rows) in enumerate(attr.values()): acc.append({"bufferView": 0, "componentType": codes[ty], "count": len(rows), "type": kinds[nc], "byteOffset": sum(sizes[:k])})
        for v in R:
            for ty, nc, rows in attr.values(): data += struct.pack(f"<{nc}{ty}", *rows[v])
        at = {k: i for i, k in enumerate(attr)}
    else: at = {k: put(*v) for k, v in attr.items()}
    cut = [len(F) // 3 * k // prims * 3 for k in range(prims + 1)]; parts = [{"attributes": at} for _ in range(prims)]
    if index:
        for p, a, b in zip(parts, cut, cut[1:]): p["indices"] = put(index, 1, [(v,) for v in F[a:b]])
    if morph: parts[0]["targets"] = [{"POSITION": put("f", 3, [(0.0, 0.0, p[2] * k) for p in P])} for k in (0.1, 0.5)]
    doc = {"asset": {"version": "2.0", "generator": "test_vfa.py"}, "meshes": [{"primitives": parts}], "bufferViews": views, "accessors": acc}; chan = []; samp = []
    for b in range(bones):
        k = [0.3 * b + 0.05 * j for j in range(keys)]; time = put("f", 1, [(j / 30,) for j in range(keys)]) if b % 4 == 0 else time
        for path, nc, rows in (("rotation", 4, [(math.sin(a) * 0.6, math.sin(a) * 0.64, math.sin(a) * 0.48, math.cos(a)) for a in k]), ("translation", 3, [(a, 1.5, math.sin(a)) for a in k])):
            chan.append({"sampler": len(samp), "target": {"node": b, "path": path}}); samp.append({"input": time, "output": put("f", nc, rows)})
    if bones: doc["animations"] = [{"channels": chan, "samplers": samp}]
    if picture: data.extend(bytes(-len(data) % 4)); views.append({"buffer": 0, "byteOffset": len(data), "byteLength": len(picture)}); data += picture; doc["images"] = [{"bufferView": len(views) - 1, "mimeType": "image/png"}]
    data.extend(bytes(-len(data) % 4)); doc["buffers"] = [{"byteLength": len(data)}]
    if edit: edit(doc)
    return glb_join(doc, bytes(data))

def t2_glb(work, quick):
    import vfa2 as V2, vulp_ref as R
    try: import _vulp as C
    except ImportError:
        check("vfa2 glb: the _vulp C extension is built", False, "not importable"); return
    rnd = random.Random(99); n = 8 if quick else 12; S = V2.CODER_SCENE
    def with_ref(f):                                       # with the reference decoders in place of the C ones
        saved = V2._native; V2._native = R
        try: return f()
        finally: V2._native = saved
    # 1. kinds of GLB file, in C and in the reference: (arguments, meshes, tables, model)
    def sparse(doc): doc["accessors"][1]["sparse"] = {"count": 1}
    cases = {"plain": ({}, 1, 0, 1), "one-byte vertex numbers": (dict(index="B"), 1, 0, 1), "four-byte vertex numbers": (dict(index="I", tangents=True), 1, 0, 1), "interleaved": (dict(interleave=True, tangents=True, colour="B"), 1, 0, 1),
             "three parts": (dict(prims=3, colour="f"), 1, 0, 1), "no faces": (dict(index=None), 1, 0, 1), "skin and animation": (dict(skin=True, bones=5), 1, 12, 2), "morph targets": (dict(morph=True, colour="H"), 1, 0, 1),
             "a picture inside": (dict(picture=rnd.randbytes(3000)), 1, 0, 1), "a sparse accessor": (dict(edit=sparse), 1, 0, 1)}
    files = {k: glb_file(n, **v[0]) for k, v in cases.items()}; bad = []
    for nm, d in files.items():
        meshes, tables = V2._glb_arrays(d); got = len(meshes), len(tables)
        if got != cases[nm][1:3]: bad.append(f"{nm}: {got} meshes and tables")
        if cases[nm][0].get("prims", 1) != len(meshes[0][1]) and nm != "no faces": bad.append(f"{nm}: {len(meshes[0][1])} face lists")
        x = V2._encode_glb_chunk(d, V2.CODER_LZ, None, 5)
        if x[2] != S or x[3] != bytes((cases[nm][3],)): bad.append(f"{nm}: {x[3]} {x[5]}"); continue
        for label, f in (("C", lambda g: g()), ("reference", with_ref)):
            try:
                if f(lambda: V2._scene_decode(x[3], x[4], len(d))) != d: bad.append(f"{nm}: {label}: wrong bytes")
            except vx.VFAError as ex: bad.append(f"{nm}: {label}: {ex}")
    check(f"vfa2 glb: C and the reference decode {len(files)} kinds of GLB file exactly", not bad, str(bad[:5]))
    big = glb_file(40 if quick else 80, tangents=True, bones=12); x = V2._encode_glb_chunk(big, V2.CODER_LZ, None, 9); lz = len(C.lz_encode(big, 9))
    check(f"vfa2 glb: less than two thirds of vulp-lz -9 on a {len(big):,}-byte model ({len(x[4]):,} B vs {lz:,} B)", x[2] == S and len(x[4]) * 3 < lz * 2)
    # unit quaternions: one number of four is free; rows that are none, NaN and the like come back too
    import math
    def quat(k): a = k * 0.1; q = [math.sin(a) * 0.6, math.sin(a) * 0.64, math.sin(a) * 0.48, math.cos(a)]; return q[k // 50 % 4:] + q[:k // 50 % 4]
    q = struct.pack("<2000f", *(x * (1 if k % 90 else 3) for k in range(500) for x in quat(k))); odd = bytearray(q)
    for k in range(0, len(odd) - 4, 148): odd[k:k + 4] = struct.pack("<I", rnd.choice((0x7fc00001, 0x7f800000, 0xff800000, 0x80000000, 1, 0x7f7fffff, 0x3f800001)))
    dbl = struct.pack("<2000d", *(x for k in range(500) for x in quat(k))); bad = []; sizes = {}
    for nm, d, ty in (("unit", q, 0), ("odd", bytes(odd), 0), ("f64", dbl, 1), ("noise", rnd.randbytes(8000), 0)):
        for role in (V2.ROLE_TRK, V2.ROLE_QUA):
            lay = struct.pack("<7I", 0, role | ty << 8, 4, len(d) // (16 << ty), 0, 0, 1); e, rest = C.mesh_encode(d, lay); sizes[nm, role] = len(e)
            for impl in (C, R):
                if impl.mesh_decode(e, lay, rest, len(d)) != d: bad.append((nm, role, impl.__name__))
    check("vfa2 glb: tracks of quaternions come back exactly, unit or not", not bad, str(bad)); a, b = (sizes["unit", k] for k in (V2.ROLE_TRK, V2.ROLE_QUA))
    check(f"vfa2 glb: a track of unit quaternions is smaller as such ({b:,} B vs {a:,} B)", b * 10 < a * 9)
    # 2. the archive: who gets vulp-scene, every mode round-trips, same bytes for any thread count
    top = work / "glb_src"; shutil.rmtree(top, ignore_errors=True); d = top / "m"; d.mkdir(parents=True)
    big = glb_file(24, tangents=True, skin=True, bones=8, seed=5); mid = glb_file(10, seed=6, bones=3); assert len(big) > 20_000 and 4096 < len(mid) < 1 << 14, (len(big), len(mid))
    def wrong(doc): doc["accessors"][3]["byteOffset"] = 2
    files = {"a_wave.glb": big, "b_note.txt": b"not a mesh\n" * 900, "c_copy.glb": big, "d_big.VRM": glb_file(25, index="I", interleave=True, prims=2), "e_mid.glb": mid, "f_old.glb": b"glTF\1\0\0\0" + big[8:], "g_index.glb": glb_file(24, edit=wrong),
             "h_cut.glb": big[:-9000], "i_tiny.glb": glb_file(2), "j_head.glb": b"glTF\2\0\0\0" + b"\xff" * 9000, "k_empty.glb": b"", "l_wave.bin": glb_file(20), "m_json.glb": glb_join(b"{" * 9000, bytes(9000))}
    for nm, b in files.items(): (d / nm).write_bytes(b)
    def coder_of(arc):
        with vx.open_container(str(arc)) as c:
            c.unlock(None); return {e["path"].split("/")[-1]: {c.chunks[x[0]][3] for x in e["extents"]} for e in c.entries}
    want = {"a_wave.glb", "c_copy.glb", "d_big.VRM", "e_mid.glb", "g_index.glb", "h_cut.glb"}; small = {k for k in want if len(files[k]) < 1 << 14}
    for label, flags, names in (("--method cm", ["--method", "cm"], want), ("--glb on", ["--glb", "on"], want), ("--glb on --solid", ["--glb", "on", "--solid"], want - small),
                                ("--glb on, 16 KiB chunks", ["--glb", "on", "--chunk-exp", "14"], small), ("--glb on --no-dedup", ["--glb", "on", "--no-dedup"], want),
                                ("default", [], set()), ("--method cm --glb off", ["--method", "cm", "--glb", "off"], set())):
        arc = work / "glb.vfa"; r = vfa("c", arc, "m", "--format", "vfa2", "--threads", "1", *flags, cwd=top)
        if not check(f"vfa2 glb: 'vfa c {label}' creates an archive", r.returncode == 0, r.stderr[-300:]): continue
        by = coder_of(arc)
        check(f"vfa2 glb: {label}: vulp-scene is used for {len(names)} of the files", {k for k, v in by.items() if S in v} == names, str(by))
        ok, why = extract_cmp(arc, d, work); check(f"vfa2 glb: {label}: 'vfa t' passes, extracts byte-identically", ok and vfa("t", arc).returncode == 0, why)
        if names:
            arc2 = work / "glb2.vfa"; vfa("c", arc2, "m", "--format", "vfa2", "--threads", "4", *flags, cwd=top)
            check(f"vfa2 glb: {label}: 4 threads write the same bytes", arc.read_bytes() == arc2.read_bytes())
    p = build2(work / "glb_enc.vfa", [("z/a.glb", big)], coder=V2.CODER_LZ, filt=None, glb=True, password=b"pw", kdf=(1, 8192, 1))
    with vx.open_container(str(p)) as c:
        c.unlock("pw"); check("vfa2 glb: encrypted archive", [x[3] for x in c.chunks] == [S] and b"".join(bytes(x) for x in c.iter_entry(next(e for e in c.entries if e["size"]))) == big)
    # damaged payloads: refused with a VFAError, or the damage did not matter (the archive's checksum would catch other bytes)
    cp, pay = V2._encode_glb_chunk(mid, V2.CODER_LZ, None, 5)[3:5]; bad = []; res = {"refused": 0, "decoded": 0}
    for k in range(300 if quick else 3000):
        m, how = mutate(pay, rnd); out = []
        for f in (lambda g: g(), with_ref)[:2 if k % 10 == 0 else 1]:
            try: out.append(f(lambda: V2._scene_decode(cp, m, len(mid)))); res["decoded"] += 1
            except vx.VFAError: res["refused"] += 1; out.append(None)
            except Exception as ex: bad.append((how, repr(ex)))
        if len(set(out)) > 1: bad.append((how, "the decoders differ"))
    check(f"vfa2 glb: damaged payloads are refused cleanly, by both decoders alike {res}", not bad and res["refused"], str(bad[:4]))
    # damaged GLB files, and JSON that says odd things, are packed without an error and come back exactly
    bad = []; kept = 0; size = int.from_bytes(mid[12:16], "little"); doc = json.loads(mid[20:20 + size]); data = mid[28 + size:]
    values = (None, True, -1, 0, 1, 3, 2 ** 31, 2 ** 70, 1.5, 1e300, "", "VEC3", "x", [], {}, [0], [[]], {"a": 1}, 5121, 5126)
    def spoil(x):                                          # one value somewhere in the JSON part is another one
        while True:
            keys = list(x) if isinstance(x, dict) else range(len(x)); k = rnd.choice(keys); v = x[k]
            if not isinstance(v, (dict, list)) or not v or rnd.random() < 0.15: x[k] = rnd.choice(values); return
            x = v
    for k in range(600 if quick else 5000):
        if k % 3: y = json.loads(json.dumps(doc)); [spoil(y) for _ in range(1 + k % 2)]; x = glb_join(y, data); how = f"JSON {k}"
        else: x, how = mutate(mid, rnd)
        try:
            _, _, cid, cp2, pay2, _ = V2._encode_glb_chunk(x, V2.CODER_LZ, None, 1); kept += cid == S
            if cid == S and V2._scene_decode(cp2, pay2, len(x)) != x: bad.append((how, "wrong bytes"))
        except Exception as ex: bad.append((how, repr(ex)))
    check(f"vfa2 glb: damaged GLB files are packed without an error and come back exactly ({kept} with vulp-scene)", not bad and kept, str(bad[:4]))
    # files that would take long: accessors that overlap, many parts with many names, a huge JSON part
    import time
    view = {"bufferViews": [{"byteStride": 4}]}; over = [{"bufferView": 0, "componentType": 5121, "type": "VEC3", "count": 249000, "byteOffset": k % 4} for k in range(60000)]; t0 = time.time()
    for x in (glb_join({**view, "accessors": over}, bytes(1000000)), glb_join(b"[" + b"{}," * 2000000 + b"{}]", bytes(4)), glb_join(b"[" * 3000000, bytes(4)), glb_join(b" " * (V2.GLB_JSON + 4), bytes(4)),
              glb_join({"bufferViews": [{}], "accessors": [{"bufferView": 0, "componentType": 5126, "type": "VEC3", "count": 9}] * 2, "meshes": [{"primitives": [{"attributes": {"POSITION": 0, f"A{k % 9000}": 1}} for k in range(50000)]}]}, bytes(999))): V2._glb_arrays(x)
    check(f"vfa2 glb: files made to be slow are read quickly ({time.time() - t0:.1f} s)", time.time() - t0 < 20)
    # memory; appending; refusals by name
    import vfa as V
    large = work / "glb_large.glb"
    with open(large, "wb") as fh: fh.write(mid[:300]); fh.truncate(40 << 20)
    a = V.build_argparser().parse_args(["c", "x.vfa", "y", "--format", "vfa2", "--glb", "on", "--threads", "8", "--max-ram-mib", "6000"])
    n1, n2 = (V._v2_workers(a, list(V.iter_tree([str(x)])), V2.CODER_LZ, 1 << 26) for x in (large, d / "a_wave.glb")); large.unlink()
    check("vfa2 glb: the memory budget covers the largest GLB file", n1 < n2 and (n1 == 1 or n1 * ((128 << 20) + V2.mesh_model_bytes(40 << 20, 0)) <= 6000 << 20), f"{n1}, {n2} workers")
    plain = work / "glb_app.vfa"; vfa("c", plain, "m/b_note.txt", "--format", "vfa2", cwd=top); vfa("a", plain, "m/d_big.VRM", "--glb", "on", cwd=top)
    by = coder_of(plain); check("vfa2 glb: 'vfa a --glb on' appends a GLB chunk to an ordinary archive", by["d_big.VRM"] == {S} and by["b_note.txt"] == {V2.CODER_LZ}, str(by))
    saved = V2.SCENE_MODELS; V2.SCENE_MODELS = (1,)
    try: V2._scene_decode(cp, pay, len(mid)); check("vfa2 refuse: a reader without quaternions names the model", False, "accepted")
    except vx.VFAError as ex: check("vfa2 refuse: a reader without quaternions names the model", "vulp-scene model 2" in str(ex), str(ex))
    finally: V2.SCENE_MODELS = saved
    for argv, why in ((["--format", "vfa2", "--method", "tans", "--glb", "on"], "--glb on needs"), (["--format", "vfa1", "--glb", "on"], "--format vfa2 only")):
        r = vfa("c", work / "glb_no.vfa", "m/b_note.txt", *argv, cwd=top, expect=None)
        check(f"vfa2 glb: '{' '.join(argv)}' is refused", r.returncode != 0 and why in r.stderr + r.stdout, r.stderr[-200:])

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--format", choices=["vfa1", "vfa2", "all"], default="all")
    ap.add_argument("--quick", action="store_true"); ap.add_argument("--big", action="store_true")
    ap.add_argument("--fuzz", type=int, default=None); ap.add_argument("--only"); ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    groups = set(a.only.split(",")) if a.only else {"roundtrip", "sample", "encrypt", "append", "ra", "refuse", "paths",
                                                     "fuzz", "determinism", "sfx", "signed", "codec", "native", "lz", "cm", "stl", "obj", "3mf", "ply", "fbx", "glb", "dedup", "checkpoint", "recovery", "create"}
    if a.big: groups.add("big")
    n = a.fuzz if a.fuzz is not None else (150 if a.quick else 600)
    work = pathlib.Path(tempfile.mkdtemp(prefix="vfa-test-"))
    print(f"work dir: {work}")
    suites = {
        "vfa1": [("roundtrip", lambda c: t_roundtrip(work, c)), ("sample", lambda c: t_sample(work)),
                 ("encrypt", lambda c: t_encrypt(work, c)), ("append", lambda c: t_append(work, c)),
                 ("ra", lambda c: t_random_access(work)), ("refuse", lambda c: t_refuse(work)), ("paths", lambda c: t_paths(work)),
                 ("determinism", lambda c: t_determinism(work, c)), ("sfx", lambda c: t_sfx(work, c)),
                 ("signed", lambda c: t_signed(work, c, "vfa1")), ("fuzz", lambda c: t_fuzz(work, n, a.quick)),
                 ("create", lambda c: t_create(work, "vfa1")), ("big", lambda c: t_big(work, "vfa1"))],
        "vfa2": [("roundtrip", lambda c: t2_roundtrip(work, c)), ("sample", lambda c: t2_sample(work)),
                 ("encrypt", lambda c: t2_encrypt(work, c)), ("append", lambda c: t2_append(work, c)),
                 ("ra", lambda c: t2_random_access(work)),
                 ("refuse", lambda c: t2_refuse(work)), ("paths", lambda c: t2_paths(work)),
                 ("determinism", lambda c: t2_determinism(work, c)), ("sfx", lambda c: t2_sfx(work, c)),
                 ("signed", lambda c: t_signed(work, c, "vfa2")), ("codec", lambda c: t2_codec(work, c)),
                 ("native", lambda c: t2_native(work, c)), ("lz", lambda c: t2_lz(work, c)),
                 ("cm", lambda c: t2_cm(work, c, a.quick)),
                 ("stl", lambda c: t2_stl(work, a.quick)), ("obj", lambda c: t2_obj(work, a.quick)), ("3mf", lambda c: t2_3mf(work, a.quick)), ("ply", lambda c: t2_ply(work, a.quick)), ("fbx", lambda c: t2_fbx(work, a.quick)), ("glb", lambda c: t2_glb(work, a.quick)),
                 ("dedup", lambda c: t2_dedup(work, c)), ("checkpoint", lambda c: t2_checkpoint(work, c)), ("recovery", lambda c: t2_recovery(work, c, a.quick)), ("fuzz", lambda c: t2_fuzz(work, n, a.quick)),
                 ("create", lambda c: t_create(work, "vfa2")), ("big", lambda c: t_big(work, "vfa2"))],
    }
    try:
        corpus = make_corpus(work / "corpus")
        t0 = time.perf_counter()
        for fmt in (["vfa1", "vfa2"] if a.format == "all" else [a.format]):
            print(f"\n==== {fmt}")
            for g, fn in suites[fmt]:
                if g in groups: fn(corpus)
        print(f"\n{len(FAILS)} failed, {len(SKIPS)} skipped, in {time.perf_counter() - t0:.0f}s")
        for f in FAILS: print("  FAILED:", f)
    finally:
        if not a.keep: shutil.rmtree(work, ignore_errors=True)
    return 1 if FAILS else 0

if __name__ == "__main__":
    sys.exit(main())
