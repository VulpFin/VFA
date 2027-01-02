# 📦 VFA (VulpFin File Archive)

**VFA** is a custom archiver format and toolchain, designed as part of the **TG11 Ecosystem** (used also in Boundless and GridGoblin projects).
It blends the features of 7-Zip and RAR with a modern, Python-powered backend, plus a sleek fox-themed identity 🦊🐟.

## Features

* Multiple compression methods: **Zstandard, LZMA, zlib, Brotli**
* **Solid archives** with optional chunking and grouping by extension
* **Append support** (add files to existing archives)
* **Encryption**: AES-256-GCM with Argon2id / scrypt KDFs
* **Password protection**
* **Recovery data** (optional, VFA2): repair a damaged archive
* **Self-extracting (SFX) executables** on Windows
* Verbose/debug logging with aligned timestamps, ETA, ratios, and stats
* Metadata preservation:

  * Windows: hidden, system, ACLs, NTFS streams
  * Linux/Unix: permissions, ownership, symlinks, hardlinks, xattrs, ACLs, SELinux context
  * Optional sparse file support
* Cross-platform (Windows / Linux / macOS with Python 3.9+)

## Usage

Basic example:

```bash
# Create a compressed archive
vfa c mydata.vfa ./data --method zstd --level 19 --solid --solid-by ext

# Extract
vfa x mydata.vfa -o ./restore

# Create an encrypted archive
vfa c secret.vfa ./docs --method lzma --level 9 --solid --password

# VFA2 (the new chunked format, VFA2.md): vulp-lz by default, auto filters, dedup across files
vfa c data.vfa ./data --format vfa2 --solid --level 9

# VFA2 maximum compression: context mixing where it wins (about 20% smaller than xz -9e on text and code),
# vulp-lz elsewhere. Slow both ways (about 1 MB/s to create and to extract).
vfa c data.vfa ./data --format vfa2 --solid --method cm

# Binary STL models: about half the size, unpacking at about 10 MB/s. --method cm does this by itself; --stl on adds it to
# the default method. VFA versions without this coder (2.0.0a4 and older) cannot extract those models.
vfa c models.vfa ./models --format vfa2 --stl on

# OBJ models: about a third of the size that vulp-lz gives, unpacking at about 10 MB/s. --method cm includes it; --obj on
# adds it to the default method. VFA versions without this coder (2.0.0a4 and older) cannot extract those models.
vfa c models.vfa ./models --format vfa2 --obj on

# 3MF models: less than half the size of the other methods, which can do almost nothing with them because they are ZIP files
# inside. Slower: 1 to 2 MB/s. The extracted file is the same byte for byte. --method cm includes it.
vfa c models.vfa ./models --format vfa2 --3mf on

# Binary PLY models: meshes take less than half the size that vulp-lz gives, point clouds about 20% less. About 4 MB/s to
# create and 6 MB/s to extract. --method cm includes it; older VFA versions cannot extract those models.
vfa c models.vfa ./models --format vfa2 --ply on

# Binary FBX models: about 40% less than vulp-lz gives, as FBX files are packed inside. About 2 MB/s to create and 4 MB/s to
# extract. The extracted file is the same byte for byte. --method cm includes it; older VFA versions cannot extract those models.
vfa c models.vfa ./models --format vfa2 --fbx on

# GLB models (.glb, .vrm): about 40% less than vulp-lz gives if there are few pictures inside; pictures do not get smaller.
# About 3 MB/s to create and 5 MB/s to extract. --method cm includes it; older VFA versions cannot extract those models.
vfa c models.vfa ./models --format vfa2 --glb on

# Add files to an existing archive (VFA1 or VFA2). In VFA2, a path that is already there is replaced.
vfa a data.vfa ./more

# A long pack that may be interrupted (VFA2): run the same command again, and it continues
vfa c big.vfa ./big --format vfa2 --checkpoint

# Recovery data (VFA2): 5% extra, from which damage of about that size can be repaired. Older versions read the archive as usual.
vfa c data.vfa ./data --format vfa2 --recovery 5
vfa rr data.vfa 5          # add it to an existing archive, or change it; 0 removes it
vfa t data.vfa             # also checks the recovery data
vfa r data.vfa             # damaged? writes data.repaired.vfa, identical to the original (no password needed)

# Which version is this?
vfa --version

# The viewer, which also has a window to create archives (the New button)
vfa-viewer                              # from source: python vfa_viewer.py
vfa-viewer --create ./data ./notes.txt  # straight to that window, with these in the list

# Build executables for your platform.

# Windows (PowerShell)
py build.py
python build.py --debug
python build.py --name-suffix _beta --noconsole-sfx

# Linux / macOS
python3 build.py
python3 build.py --debug --name-suffix _beta
```

![The window that creates an archive: choosing options, and packing](Images/create-window.png)

### Releases (all platforms, all Python versions)

`release.py` builds and tests a whole release into `release/<version>/` (version: `vfa_version.py`):

```bash
python release.py           # this OS
python release.py --wsl     # Windows: then the same again inside WSL, for Linux
```

For each Python (3.10, 3.12, 3.13, 3.14 by default; `--pythons`), it:
- creates a build environment in `.buildenv/` on first use;
- builds the C codec;
- runs `test_vfa.py --quick` (`--tests full|none`);
- builds a wheel for the `vfvfa` PyPI package. Linux wheels are repaired to manylinux.

With Python 3.13 (`--exe-python`), it then builds the executables:

| folder | contents |
|---|---|
| `portable/` | single-file `vfa`, `vfa_viewer`, `vfa_sfx`, `vfa_sfi`, each also `-windowless` (Windows) |
| `install/` | folder builds of `vfa` and `vfa_viewer` (faster start: nothing to unpack), console and windowless |
| `archives/` | each folder build as `.zip` (Windows) / `.tar.gz` (Linux) |
| `installers/` | each folder build as a VFA self-finishing installer (checked to start with `--info`) |
| `pypi/` | wheels for every OS and Python, plus the sdist (upload with `twine upload release/<version>/pypi/*`) |

At the end everything is collected into `release/<version>/upload/` (`--assemble-only` redoes just that step):
`github/` holds one asset per download (each OS's portable archive with all its executables, the install-folder
archives, the installers, the source as zip and tar.gz, and `vfa-<version>-all.zip` with all of it plus the PyPI
files), `pypi/` the wheels and sdist for `twine upload release/<version>/upload/pypi/*`, and `SHA256SUMS.txt`
covers both. Only what the `RESULTS-<os>.md` reports say was built goes in; it ends with a list of anything missing (an OS's
report, a Python version one OS skipped, an untested or failed row, a wheel, any of the expected executables,
a build from uncommitted changes, reports from different commits). Each report records the commit and architecture it was
built from; the source archives and the README/LICENSE in the bundles come from that commit, not from whatever is
checked out later.
Publish only when it says complete.

Each step shows one live status line (elapsed time, test counts, a progress bar once an earlier run's count is known);
its full output goes to `release/<version>/logs/`, and a failing step prints its last lines. `--verbose` shows
everything as it runs.

Results per OS: `release/<version>/RESULTS-<os>.md`. Python versions come from the `py` launcher on Windows, and from
`pythonX.Y` on PATH or [uv](https://docs.astral.sh/uv/) elsewhere. With `--wsl`, WSL needs a `python3` and either the
Python versions or uv. A mapped network drive must first be mounted in WSL (`sudo mount -t drvfs U: /mnt/u`).

To pack your own SFX or installer, use `pack_sfi.py` (`--sfx` for a plain SFX) rather than `copy /b` when the payload
contains a PyInstaller program. It appends a copy of the stub's PyInstaller cookie, so the stub still starts.

---

## Current Features
- Multiple compression methods: Zstandard, LZMA, zlib, Brotli
- Solid archives with optional chunking and grouping by extension
- Archive append support
- AES-256-GCM encryption (Argon2id / scrypt KDFs)
- Password-protected archives
- Self-extracting (SFX) executables for Windows
- Verbose/debug logging with ETA, ratios, and per-file stats
- Metadata preservation:
  - Windows: hidden, system, ACLs, NTFS streams
  - Linux: permissions, ownership, symlinks, hardlinks, xattrs, ACLs, SELinux context
- Optional sparse file handling
- Cross-platform (Windows, Linux, macOS)
- Parallel compression and extraction (`--threads`, automatic by default)
- Viewer to browse, test, extract and create archives (`vfa_viewer`)
- Checkpoint and restart for long packs (`--checkpoint`, VFA2)
- Recovery data and repair (`--recovery`, `vfa rr`, `vfa r`; VFA2)

## Planned / Future Features
- Drag and drop in the viewer, and adding to an existing archive from it
- Built-in SFX creator (no need to manually append stub + archive)
- Integration with cloud storage backends (e.g. S3, WebDAV)
- Plugin system for new compression/encryption methods

---

Copyright © 2025 TG11 LLC
