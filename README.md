# File Integrity Monitor (`fim.py`)

A zero-dependency Python CLI tool that creates SHA-256 cryptographic baselines for directory trees and detects unauthorized file additions, modifications, and deletions.

## Overview

`file-integrity-monitor` scans a target directory, records SHA-256 digests and file metadata in a JSON manifest (`.fim_manifest.json`), and later verifies whether files have been added, modified, or removed.

Built strictly with the Python standard library (`argparse`, `hashlib`, `json`, `pathlib`, `sys`) for deterministic offline execution and zero third-party supply-chain overhead.

## Features

- **Cryptographic baselines:** SHA-256 hashing via `hashlib`.
- **Memory-efficient scanning:** Files are read in `65536`-byte chunks, keeping memory usage constant on large files.
- **Portable paths:** Keys are normalized to relative POSIX paths (`as_posix()`), so baselines are portable across platforms.
- **Structured metadata:** Stores `sha256`, `size`, and `mtime` per indexed file in `.fim_manifest.json`.
- **Clear drift reporting:** Detects and reports `Added`, `Modified`, and `Removed` files in both text and `--json` formats.
- **CI-friendly exit codes:**
  - `0` — baseline initialized or no integrity changes detected
  - `2` — integrity drift detected during `--check`
  - `1` — invalid path, missing manifest, or malformed JSON

## Usage

```bash
# Initialize a baseline manifest for a directory
python3 fim.py --init /path/to/dir

# Verify the directory against its baseline
python3 fim.py --check /path/to/dir

# Output structured JSON report
python3 fim.py --check /path/to/dir --json 

```

### Example output

```text
ALERT: Changes detected in '/path/to/dir':
  + Added:    c.txt
  ~ Modified: a.txt
  - Removed:  b.txt
```

## Engineering Trade-offs & Design Decisions

- **Chunked streaming (`65536` bytes):** Prevents high memory consumption when hashing large files instead of reading whole files into RAM.
- **Standard library only:** Avoids external dependencies and installation friction while remaining fully offline-capable.
- **Manifest self-exclusion:** `.fim_manifest.json` is excluded from directory scans to prevent self-referential baseline drift.
- **Explicit exit code `2` for drift:** Separates detected file changes from operational/runtime errors (`1`) for scripting and automation pipelines.

## Roadmap

- Optional HMAC-signed manifest to prevent tampering with the baseline itself.
- Configurable ignore patterns (glob/exclude lists) for cache/build directories.
- Parallel hashing with `concurrent.futures` for large trees.
- Unit test suite using `unittest` / `pytest` covering edge cases (empty dirs, unreadable files, corrupt JSON).
