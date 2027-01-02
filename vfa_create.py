# Copyright (C) 2025 TG11  -  AGPL-3.0-or-later (see LICENSE)
#!/usr/bin/env python3
"""
vfa_create - the window that makes a new .vfa archive (opened by vfa_viewer: the New button, or `vfa-viewer --create`).

No packing code lives here. A job turns the choices in the window into the options of `vfa c` and runs vfa.cmd_create in
a child process, so the archive is what the command line would write and the window stays responsive. Cancel ends that
process at once.

Two things differ from typing `vfa c out.vfa <full path>`:
  - each chosen file or folder is stored under its own name ("docs/a.txt"), not under the full path it was picked by,
    which extraction would refuse;
  - the archive is written to <output>.<random>.part and takes the output's place only when it is complete, so a failed
    or cancelled job leaves an archive that was already there as it was.

The first half (names, jobs) does not need Tk; test_vfa.py runs it without a display.
"""
import multiprocessing as mp
import os, pathlib, queue, secrets, shutil, stat, sys, threading, time
from typing import List, Optional, Tuple

try:
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
except ImportError:                           # vfa_viewer reports it
    tk = ttk = filedialog = messagebox = None

import vfa

# ---------------------------------------------------------------- names

def item_name(path: str) -> str:
    """Name in the archive for a chosen file or folder: its own name, or the drive letter for a whole drive."""
    p = pathlib.Path(path)
    return p.name or p.drive.strip(":\\/").replace("\\", "_").replace("/", "_") or "root"

def unique_name(name: str, used) -> str:
    """name, or "name (2)" and so on if it is taken. Upper and lower case count as the same, as on Windows."""
    used = {u.casefold() for u in used}
    stem, ext = os.path.splitext(name); new = name; n = 2
    while new.casefold() in used: new = f"{stem} ({n}){ext}"; n += 1
    return new

def covers(a: str, b: str) -> bool:
    """Whether path b is a or is somewhere below it."""
    a, b = os.path.normcase(a), os.path.normcase(b)
    return a == b or b.startswith(a.rstrip(os.sep) + os.sep)

def add_path(items: List[Tuple[str, str]], path: str) -> bool:
    """Add path to the list of (path, name in the archive). Nothing is stored twice: a path inside a folder that is
    listed is not added (returns False), and a new folder takes the place of listed paths inside it."""
    path = os.path.abspath(path)
    if any(covers(p, path) for p, _ in items): return False
    items[:] = [it for it in items if not covers(path, it[0])]
    items.append((path, unique_name(item_name(path), [n for _, n in items])))
    return True

def replaces_input(output: str, items) -> bool:
    """Whether writing output would replace one of the chosen files, also when a link or another spelling leads to it."""
    def same(p):
        try: return os.path.samefile(p, output)
        except OSError: return os.path.normcase(p) == os.path.normcase(output)      # one of them does not exist
    return any(same(p) for p, _ in items)

# ---------------------------------------------------------------- what to run

FORMATS = ("vfa1", "vfa2")
LEVELS = ("Store", "Fast", "Normal", "Maximum")
# options of `vfa c` for each choice; Normal is the command line's own default
OPTIONS = {
    ("vfa1", "Store"): ["--method", "none"],   ("vfa2", "Store"): ["--method", "stored"],
    ("vfa1", "Fast"): ["--level", "1"],        ("vfa2", "Fast"): ["--level", "1"],
    ("vfa1", "Normal"): [],                    ("vfa2", "Normal"): [],
    ("vfa1", "Maximum"): ["--method", "lzma", "--level", "9"], ("vfa2", "Maximum"): ["--method", "cm"],
}

def default_format() -> str:
    return vfa.build_argparser().parse_args(["c", "x", "x"]).format

def create_argv(output: str, fmt: str, level: str, solid=False, models=False, encrypt=False) -> List[str]:
    """The `vfa c` command for the choices in the window (the input is a placeholder: see _work)."""
    argv = ["c", output, ".", "--format", fmt, *OPTIONS[fmt, level]]
    if solid: argv += ["--solid", "--solid-by", "ext"]
    if fmt == "vfa2" and level != "Store":
        for o in ("--stl", "--obj", "--3mf", "--ply", "--fbx", "--glb"): argv += [o, "on" if models else "off"]
    if encrypt: argv.append("--password")
    return argv

class _Log(vfa.VLog):
    """Keeps warnings for the window instead of printing them."""
    def __init__(self): super().__init__("warning"); self.lines = []
    def _emit(self, lvl, name, msg):
        if self.level >= lvl: self.lines.append(msg)

def _work(conn, output, part, items, argv, password):
    """Child process: write the archive to part, reporting through conn."""
    sys.stdout = sys.stderr = open(os.devnull, "w", encoding="utf-8")     # a windowless build has neither
    log = vfa.LOGGER = _Log(); last = [0.0]
    def on_progress(p):
        now = time.monotonic(); finished = p.done_files >= p.total_files
        if now - last[0] < 0.1 and not finished: return
        last[0] = now
        conn.send(("progress", p.done_bytes, p.total_bytes, p.done_files, p.total_files, p.current_file))
    try:
        args = vfa.build_argparser().parse_args(argv)
        args.output = part; args.password_text = password; args.on_progress = on_progress
        args.items = []; names = {}
        try: old = os.stat(output)
        except OSError: old = None
        for path, name in items:
            root = pathlib.Path(path)
            for fp, st, et in vfa.iter_tree([path]):
                if old is not None and os.path.samestat(st, old):
                    log.warning(f"Left out {fp}: it is the archive being replaced"); continue
                args.items.append((fp, st, et)); names[fp] = str(pathlib.Path(name) / fp.relative_to(root))
        args.stored_name = names.__getitem__
        nfiles = sum(1 for it in args.items if it[2] != vfa.ET_DIR)
        vfa.cmd_create(args)
        conn.send(("done", nfiles, sum(it[1].st_size for it in args.items if it[2] == vfa.ET_FILE), os.path.getsize(part), log.lines))
    except BaseException as e:
        try: os.remove(part)
        except OSError: pass
        if isinstance(e, MemoryError): text = "Not enough memory."
        elif isinstance(e, OSError): text = (e.strerror or str(e)) + (f":\n{output if e.filename == part else e.filename}" if e.filename else "")
        elif isinstance(e, (SystemExit, vfa.VFAError)): text = str(e)
        else: text = f"{type(e).__name__}: {e}"
        try: conn.send(("error", text))
        except OSError: pass                                     # the window is gone

def replace_hint(output: str, e: OSError, windows=os.name == "nt") -> str:
    """What to add to the message when the finished archive could not take the place of output. Windows says "Access is
    denied" both for a read-only file and for one that is open; elsewhere neither of them prevents the replacement."""
    if not windows or not isinstance(e, PermissionError): return ""
    try: mode = os.stat(output).st_mode
    except OSError: return ""
    in_use = getattr(e, "winerror", None) in (32, 33)        # sharing or lock violation
    if not in_use and not mode & stat.S_IWRITE:
        return "\nThe archive that is there is marked read-only. Clear Read-only in its properties, or choose another name."
    return "\nIs it open in another program?" + ("" if in_use else " If not, you may not have permission to replace it.")

class Job:
    """One archive being created. Call poll() regularly; after its last event ("done" or "error") the job is over."""
    def __init__(self, output: str, items: List[Tuple[str, str]], argv: List[str], password: Optional[str] = None):
        self.output = os.path.realpath(output)                   # through a symlink: replace the archive, not the link
        self.part = f"{self.output}.{secrets.token_hex(4)}.part"
        ctx = mp.get_context("spawn")                            # the same on every OS; fork and Tk do not mix
        self.conn, child = ctx.Pipe(duplex=False)
        self.proc = ctx.Process(target=_work, args=(child, self.output, self.part, list(items), argv, password), daemon=True)
        self.proc.start(); child.close()

    def poll(self) -> list:
        events = []
        try:
            while self.conn.poll():
                ev = self.conn.recv()
                if ev[0] != "progress": ev = self._end(ev)
                events.append(ev)
                if ev[0] != "progress": break
        except (EOFError, OSError):
            self._cleanup()
            events.append(("error", f"The packing process stopped unexpectedly (exit code {self.proc.exitcode}). "
                                    "The computer may have run out of memory."))
        return events

    def _end(self, ev):
        self.proc.join()
        if ev[0] == "done":
            try:
                if os.path.exists(self.output) and os.name != "nt": shutil.copymode(self.output, self.part)
                os.replace(self.part, self.output)
            except OSError as e:
                ev = ("error", f"Cannot write {self.output}: {e.strerror or e}.{replace_hint(self.output, e)}")
        self._cleanup()
        return ev

    def _cleanup(self):
        self.proc.join(); self.conn.close()
        try: os.remove(self.part)
        except OSError: pass

    def cancel(self):
        self.proc.terminate(); self._cleanup()

# ---------------------------------------------------------------- the window

LEVEL_TEXT = {
    "Store": "No compression, the fastest.",
    "Fast": "Quick, with larger archives.",
    "Normal": "A good balance for most files.",
    ("vfa1", "Maximum"): "LZMA. Smaller archives, much slower to create.",
    ("vfa2", "Maximum"): "Smallest archives. Very slow: about 1 MB/s to create and also to extract.",
}
VFA_FILES = [("VFA archives", "*.vfa"), ("All files", "*.*")]

class CreateWindow(tk.Toplevel if tk else object):
    """on_open(path, password), if given, is called when the person opens the finished archive."""
    def __init__(self, master, paths=(), on_open=None):
        super().__init__(master)
        self.title("New archive"); self.minsize(640, 560)
        self.items = []; self.sizes = {}; self.job = None; self.on_open = on_open
        self.made = None                      # (path, password) of the archive just created
        self.scans = queue.Queue()
        self.confirmed = None                 # an output path the save dialog has already asked about
        self._after = None
        self._widgets()
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.bind("<Escape>", lambda ev: self.close())
        self.add(paths)
        self.update_idletasks(); self.lift(); self.focus_set()   # above the viewer when both open at once
        self._tick()

    def _widgets(self):
        import vfa2
        pad = {"padx": 10}
        self.columnconfigure(0, weight=1); self.rowconfigure(1, weight=1)
        self.form = []                        # disabled while a job runs
        def keep(w): self.form.append(w); return w

        bar = ttk.Frame(self); bar.grid(row=0, column=0, sticky="ew", pady=(10, 4), **pad)
        for text, cmd in (("Add files…", self.pick_files), ("Add folder…", self.pick_folder), ("Remove", self.remove)):
            keep(ttk.Button(bar, text=text, command=cmd)).pack(side="left", padx=(0, 6))
        self.total = tk.StringVar(); ttk.Label(bar, textvariable=self.total).pack(side="right")

        box = ttk.Frame(self); box.grid(row=1, column=0, sticky="nsew", **pad)
        box.columnconfigure(0, weight=1); box.rowconfigure(0, weight=1)
        self.tree = ttk.Treeview(box, columns=("files", "size", "from"), height=7)
        for c, text, width, anchor in (("#0", "Name in archive", 200, "w"), ("files", "Files", 70, "e"),
                                       ("size", "Size", 90, "e"), ("from", "Location", 260, "w")):
            self.tree.heading(c, text=text, anchor=anchor); self.tree.column(c, width=width, anchor=anchor, stretch=c in ("#0", "from"))
        self.tree.grid(row=0, column=0, sticky="nsew")
        sb = ttk.Scrollbar(box, command=self.tree.yview); sb.grid(row=0, column=1, sticky="ns")
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.bind("<Delete>", lambda ev: self.remove())

        f = ttk.Frame(self); f.grid(row=2, column=0, sticky="ew", pady=8, **pad); f.columnconfigure(1, weight=1)
        ttk.Label(f, text="Save as").grid(row=0, column=0, sticky="w", pady=3)
        self.output = tk.StringVar()
        keep(ttk.Entry(f, textvariable=self.output)).grid(row=0, column=1, sticky="ew", padx=6)
        keep(ttk.Button(f, text="Browse…", command=self.pick_output)).grid(row=0, column=2)

        ttk.Label(f, text="Format").grid(row=1, column=0, sticky="w", pady=3)
        self.fmt = tk.StringVar(value=default_format())
        row = ttk.Frame(f); row.grid(row=1, column=1, columnspan=2, sticky="w", padx=6)
        keep(ttk.Radiobutton(row, text="VFA1 (opens in every VFA version)", value="vfa1", variable=self.fmt,
                             command=self._refresh)).pack(side="left")
        b = ttk.Radiobutton(row, text="VFA2 (newer, stores repeated data once)", value="vfa2", variable=self.fmt, command=self._refresh)
        b.pack(side="left", padx=12)
        if vfa2.NATIVE: keep(b)
        else: b.configure(state="disabled", text="VFA2 (needs the C codec, missing here)"); self.fmt.set("vfa1")

        ttk.Label(f, text="Compression").grid(row=2, column=0, sticky="w", pady=3)
        self.level = tk.StringVar(value="Normal")
        row = ttk.Frame(f); row.grid(row=2, column=1, columnspan=2, sticky="w", padx=6)
        for lv in LEVELS:
            keep(ttk.Radiobutton(row, text=lv, value=lv, variable=self.level, command=self._refresh)).pack(side="left", padx=(0, 12))
        self.hint = tk.StringVar()
        ttk.Label(f, textvariable=self.hint).grid(row=3, column=1, columnspan=2, sticky="w", padx=6)

        self.solid = tk.BooleanVar()
        keep(ttk.Checkbutton(f, text="Pack files together (solid): smaller, but slower to take out a single file",
                             variable=self.solid)).grid(row=4, column=1, columnspan=2, sticky="w", padx=6, pady=(6, 0))
        self.models = tk.BooleanVar()
        self.models_box = keep(ttk.Checkbutton(f, variable=self.models,
                                               text="Compress 3D models (STL, OBJ, 3MF, PLY, FBX, GLB) better; VFA 2.0.0a4 and older cannot extract them"))
        self.models_box.grid(row=5, column=1, columnspan=2, sticky="w", padx=6)
        self.encrypt = tk.BooleanVar()
        keep(ttk.Checkbutton(f, text="Encrypt with a password (AES-256)", variable=self.encrypt,
                             command=self._refresh)).grid(row=6, column=1, columnspan=2, sticky="w", padx=6)
        row = ttk.Frame(f); row.grid(row=7, column=1, columnspan=2, sticky="w", padx=(26, 6), pady=3)
        self.pw = tk.StringVar(); self.pw2 = tk.StringVar(); self.show = tk.BooleanVar(); self.pw_widgets = []
        for text, var in (("Password", self.pw), ("Repeat", self.pw2)):
            ttk.Label(row, text=text).pack(side="left")
            e = keep(ttk.Entry(row, textvariable=var, show="•", width=20)); e.pack(side="left", padx=(6, 12)); self.pw_widgets.append(e)
        c = keep(ttk.Checkbutton(row, text="Show", variable=self.show, command=self._refresh)); c.pack(side="left"); self.pw_widgets.append(c)

        end = ttk.Frame(self); end.grid(row=3, column=0, sticky="ew", pady=(0, 10), **pad); end.columnconfigure(0, weight=1)
        self.bar = ttk.Progressbar(end, maximum=1000); self.bar.grid(row=0, column=0, columnspan=3, sticky="ew", pady=(0, 6))
        self.status = tk.StringVar(value="Add the files and folders to pack.")
        ttk.Label(end, textvariable=self.status).grid(row=1, column=0, sticky="w")
        self.b_close = ttk.Button(end, text="Close", command=self.close); self.b_close.grid(row=1, column=1, padx=6)
        self.b_go = ttk.Button(end, text="Create", command=self.start); self.b_go.grid(row=1, column=2)
        for v in (self.output, self.fmt, self.level, self.solid, self.models, self.encrypt, self.pw, self.pw2):
            v.trace_add("write", self._edited)
        self._refresh()

    def _edited(self, *_):
        """A choice changed after an archive was created: offer Create again in place of Open archive."""
        if self.made: self.made = None; self._refresh()

    def _refresh(self):
        """Match hints and enabled widgets to the choices."""
        busy = self.job is not None; fmt, lv = self.fmt.get(), self.level.get()
        for w in self.form: w.configure(state="disabled" if busy else "normal")
        self.hint.set(LEVEL_TEXT.get(lv) or LEVEL_TEXT[fmt, lv])
        if fmt != "vfa2" or lv == "Store": self.models_box.configure(state="disabled")
        for w in self.pw_widgets:
            if not self.encrypt.get(): w.configure(state="disabled")
            if isinstance(w, ttk.Entry): w.configure(show="" if self.show.get() else "•")
        self.b_close.configure(text="Cancel" if busy else "Close")
        if busy: self.b_go.configure(text="Create", state="disabled", command=self.start)
        elif self.made and self.on_open: self.b_go.configure(text="Open archive", state="normal", command=self.open_made)
        else: self.b_go.configure(text="Create", state="normal", command=self.start)

    # ---- the list

    def pick_files(self): self.add(filedialog.askopenfilenames(parent=self, title="Add files"))
    def pick_folder(self):
        d = filedialog.askdirectory(parent=self, title="Add folder", mustexist=True)
        if d: self.add([d])

    def add(self, paths):
        known = []
        for p in paths:
            if not os.path.lexists(p): known.append(f"{p} does not exist"); continue
            if not add_path(self.items, p): known.append(f"{os.path.basename(p) or p} is already in the list")
        if paths: self._changed()
        if known: self.status.set(known[0] + (f" (and {len(known) - 1} more)" if len(known) > 1 else "") + ".")
        for p, _ in self.items:
            if p not in self.sizes:
                self.sizes[p] = None; threading.Thread(target=self._scan, args=(p,), daemon=True).start()
        if self.items and not self.output.get(): self.output.set(self._suggest())

    def _scan(self, path):
        """Thread: count a chosen item's files and bytes."""
        n = size = 0
        try:
            for _, st, et in vfa.iter_tree([path]):
                if et != vfa.ET_DIR: n += 1; size += st.st_size
        except OSError: pass                                     # reported when packing
        self.scans.put((path, n, size))

    def remove(self):
        gone = set(self.tree.selection())
        if not gone or self.job: return
        self.items = [it for it in self.items if it[0] not in gone]
        for p in gone: self.sizes.pop(p, None)
        self._changed()

    def _changed(self):
        self.made = None; self.bar["value"] = 0
        self.status.set("Ready to create." if self.items else "Add the files and folders to pack.")
        self._show_items(); self._refresh()

    def _show_items(self):
        sel = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        for p, name in self.items:
            s = self.sizes.get(p)
            self.tree.insert("", "end", iid=p, text=name, values=(f"{s[0]:,}" if s else "…", vfa.human_bytes(s[1]) if s else "…", os.path.dirname(p)))
        self.tree.selection_set([p for p in sel if self.tree.exists(p)])
        known = [self.sizes[p] for p, _ in self.items if self.sizes.get(p)]
        self.total.set(f"{sum(s[0] for s in known):,} files, {vfa.human_bytes(sum(s[1] for s in known))}" if known else "")

    def _suggest(self) -> str:
        path, name = self.items[0]; folder = os.path.dirname(path)
        if folder == path: folder = os.path.expanduser("~")      # a whole drive
        if os.path.isfile(path): name = os.path.splitext(name)[0]
        try: used = os.listdir(folder)
        except OSError: used = []
        return os.path.join(folder, unique_name(name + ".vfa", used))

    def pick_output(self):
        cur = self.output.get()
        p = filedialog.asksaveasfilename(parent=self, title="Save archive as", defaultextension=".vfa", filetypes=VFA_FILES,
                                         initialdir=os.path.dirname(cur) or None, initialfile=os.path.basename(cur) or None)
        if p: self.confirmed = os.path.abspath(p); self.output.set(self.confirmed)

    # ---- the job

    def _problem(self, output) -> Optional[str]:
        if not self.items: return "Add at least one file or folder first."
        if not output: return "Choose where to save the archive."
        if os.path.isdir(output): return f"{output} is a folder. Choose a file name for the archive."
        if not os.path.isdir(os.path.dirname(output)): return f"The folder {os.path.dirname(output)} does not exist."
        if replaces_input(output, self.items):
            return "The archive cannot replace one of the files it packs. Choose another name."
        if self.encrypt.get():
            if not self.pw.get(): return "Enter a password, or turn encryption off."
            if self.pw.get() != self.pw2.get(): return "The two passwords are not the same."
        return None

    def start(self):
        output = self.output.get().strip()
        if output:
            output = os.path.abspath(os.path.expanduser(output))
            if not os.path.splitext(output)[1] and not os.path.isdir(output): output += ".vfa"
        problem = self._problem(output)
        if problem: messagebox.showwarning("New archive", problem, parent=self); return
        if os.path.exists(output) and output != self.confirmed and \
           not messagebox.askyesno("New archive", f"{output} already exists. Replace it?", parent=self, icon="warning"): return
        self.confirmed = None; self.output.set(output)
        password = self.pw.get() if self.encrypt.get() else None
        self.job = Job(output, self.items, create_argv(output, self.fmt.get(), self.level.get(), self.solid.get(),
                                                       self.models.get(), password is not None), password)
        self.job_password = password; self.started = time.monotonic(); self.made = None
        self.bar["value"] = 0; self.status.set("Starting…"); self._refresh()

    def _tick(self):
        """Every 100 ms: results from the counting threads and the job."""
        fresh = False
        while True:
            try: path, n, size = self.scans.get_nowait()
            except queue.Empty: break
            if path in self.sizes: self.sizes[path] = (n, size); fresh = True
        if fresh: self._show_items()
        self._after = self.after(100, self._tick)                # first: a message box below runs its own event loop
        if self.job:
            for ev in self.job.poll(): getattr(self, "_on_" + ev[0])(*ev[1:])

    def _marquee(self, on):
        if on and str(self.bar["mode"]) != "indeterminate": self.bar.configure(mode="indeterminate"); self.bar.start(15)
        elif not on: self.bar.stop(); self.bar.configure(mode="determinate")

    def _on_progress(self, done, total, files, nfiles, current):
        if files >= nfiles:                                      # all read; the last blocks are still being compressed
            self._marquee(True); self.status.set("Finishing…"); return
        self.bar["value"] = 1000 * min(1.0, done / total) if total else 0
        left = ""; took = time.monotonic() - self.started
        if took > 3 and done: left = f", about {_duration(max(0, total - done) * took / done)} left"
        name = os.path.basename(current)
        if len(name) > 32: name = name[:29] + "…"
        self.status.set(f"{vfa.human_bytes(done)} of {vfa.human_bytes(total)}{left}: {name}")

    def _on_done(self, nfiles, raw, size, warnings):
        out = self.job.output; self.made = (out, self.job_password); self.job = None
        self._marquee(False); self.bar["value"] = 1000
        self.status.set(f"Created {os.path.basename(out)}: {nfiles:,} files, {vfa.human_bytes(raw)} → {vfa.human_bytes(size)}"
                        + (f" ({100 * size / raw:.0f}%)" if raw else "") + f" in {_duration(time.monotonic() - self.started)}.")
        self._refresh()
        if warnings:
            more = f"\n… and {len(warnings) - 10} more" if len(warnings) > 10 else ""
            messagebox.showwarning("New archive", "The archive was created, with these remarks:\n\n" + "\n".join(warnings[:10]) + more, parent=self)

    def _on_error(self, text):
        self.job = None; self._marquee(False); self.bar["value"] = 0
        self.status.set("The archive was not created."); self._refresh()
        messagebox.showerror("New archive", f"The archive was not created.\n\n{text}", parent=self)

    def open_made(self):
        path, password = self.made
        self.close(); self.on_open(path, password)

    def close(self):
        """Close the window; while a job runs, offer to cancel it instead."""
        if self.job:
            if messagebox.askyesno("New archive", "Stop creating this archive?", parent=self) and self.job:
                self.job.cancel(); self.job = None
                self._marquee(False); self.bar["value"] = 0; self.status.set("Cancelled."); self._refresh()
            return
        if self._after: self.after_cancel(self._after)
        self.destroy()

    def destroy(self):
        if self.job: self.job.cancel(); self.job = None          # the viewer was closed
        super().destroy()

def _duration(s: float) -> str:
    s = int(round(s))
    return f"{s} s" if s < 60 else f"{s // 60} min {s % 60} s" if s < 3600 else f"{s // 3600} h {s % 3600 // 60} min"
