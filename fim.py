#!/usr/bin/env python3
"""Simple File Integrity Monitor (FIM) using only the Python standard library."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

MANIFEST_FILENAME = ".fim_manifest.json"
HASH_ALGORITHM = "sha256"
CHUNK_SIZE = 65536


def compute_sha256(file_path: Path) -> str:
    """Compute the SHA-256 hex digest of a file."""
    digest = hashlib.new(HASH_ALGORITHM)
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def scan_directory(root_dir: Path, manifest_path: Path) -> dict[str, dict[str, Any]]:
    """Scan all regular files under root_dir and return a relative-path map."""
    records: dict[str, dict[str, Any]] = {}
    for entry in sorted(root_dir.rglob("*")):
        if entry == manifest_path or not entry.is_file():
            continue
        rel_key = entry.relative_to(root_dir).as_posix()
        stat = entry.stat()
        records[rel_key] = {
            "sha256": compute_sha256(entry),
            "size": stat.st_size,
            "mtime": stat.st_mtime,
        }
    return records


def run_init(target_dir: Path) -> dict[str, Any]:
    """Initialize a baseline integrity manifest for target_dir."""
    manifest_path = target_dir / MANIFEST_FILENAME
    files = scan_directory(target_dir, manifest_path)
    manifest_data = {
        "version": 1,
        "algorithm": HASH_ALGORITHM,
        "root": str(target_dir.resolve()),
        "files": files,
    }
    manifest_path.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")
    return {
        "mode": "init",
        "directory": str(target_dir.resolve()),
        "manifest": str(manifest_path.resolve()),
        "file_count": len(files),
    }


def run_check(target_dir: Path) -> tuple[dict[str, Any], int]:
    """Compare current directory state against the stored manifest.

    Returns a summary dictionary and an exit code (0 if unchanged, 2 if drift is
    detected, or 1 if the manifest cannot be read).
    """
    manifest_path = target_dir / MANIFEST_FILENAME
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Manifest not found: {manifest_path}")

    saved = json.loads(manifest_path.read_text(encoding="utf-8"))
    baseline_files: dict[str, dict[str, Any]] = saved.get("files", {})
    current_files = scan_directory(target_dir, manifest_path)

    added: list[str] = []
    removed: list[str] = []
    modified: list[str] = []

    for path_key, current_meta in current_files.items():
        if path_key not in baseline_files:
            added.append(path_key)
        elif current_meta["sha256"] != baseline_files[path_key].get("sha256"):
            modified.append(path_key)

    for path_key in baseline_files:
        if path_key not in current_files:
            removed.append(path_key)

    has_changes = bool(added or removed or modified)
    report = {
        "mode": "check",
        "directory": str(target_dir.resolve()),
        "manifest": str(manifest_path.resolve()),
        "status": "modified" if has_changes else "ok",
        "added": added,
        "removed": removed,
        "modified": modified,
    }
    return report, (2 if has_changes else 0)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line arguments for the File Integrity Monitor."""
    parser = argparse.ArgumentParser(
        prog="fim.py",
        description="File Integrity Monitor using SHA-256 baselines.",
    )
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument(
        "--init",
        metavar="DIR",
        type=Path,
        help="Initialize a new integrity baseline manifest for DIR.",
    )
    mode_group.add_argument(
        "--check",
        metavar="DIR",
        type=Path,
        help="Check DIR against an existing integrity baseline manifest.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit output as JSON.",
    )
    return parser.parse_args(argv)


def validate_directory(candidate: Path) -> tuple[bool, str]:
    """Validate that candidate exists and is a directory."""
    if not candidate.exists():
        return False, f"Error: Path does not exist: {candidate}"
    if not candidate.is_dir():
        return False, f"Error: Path is not a directory: {candidate}"
    return True, ""


def main(argv: list[str] | None = None) -> int:
    """Entry point for fim.py."""
    args = parse_args(argv)
    target_path: Path = args.init if args.init is not None else args.check
    is_init = args.init is not None

    valid, error_message = validate_directory(target_path)
    if not valid:
        print(error_message, file=sys.stderr)
        return 1

    try:
        if is_init:
            result = run_init(target_path)
            if args.as_json:
                print(json.dumps(result, indent=2))
            else:
                print(
                    f"Initialized manifest for '{result['directory']}' "
                    f"({result['file_count']} files indexed)."
                )
            return 0

        report, exit_code = run_check(target_path)
        if args.as_json:
            print(json.dumps(report, indent=2))
        else:
            if exit_code == 0:
                print(f"OK: No integrity changes detected in '{report['directory']}'.")
            else:
                print(f"ALERT: Changes detected in '{report['directory']}':")
                for item in report["added"]:
                    print(f"  + Added:    {item}")
                for item in report["modified"]:
                    print(f"  ~ Modified: {item}")
                for item in report["removed"]:
                    print(f"  - Removed:  {item}")
        return exit_code
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
