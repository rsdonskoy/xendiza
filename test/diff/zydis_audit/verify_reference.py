#!/usr/bin/env python3
"""Verify the pinned Zydis/Zycore reference source before an audit runs."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent.parent
DEFAULT_MANIFEST = ROOT / "test" / "data" / "zydis_audit_manifest.json"


class ReferenceError(RuntimeError):
    """Raised when the pinned reference source cannot be used."""


def load_manifest(path: Path) -> dict:
    try:
        with path.open(encoding="utf-8") as file:
            manifest = json.load(file)
    except OSError as exc:
        raise ReferenceError(f"cannot read audit manifest {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ReferenceError(f"invalid audit manifest {path}: {exc}") from exc
    if manifest.get("schema") != 1:
        raise ReferenceError(
            f"unsupported audit manifest schema {manifest.get('schema')!r}: {path}"
        )
    return manifest


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _check_revision(repo: Path, label: str, expected: str, tag: str) -> None:
    if not repo.is_dir():
        raise ReferenceError(
            f"{label} source directory not found: {repo}. "
            f"Clone the pinned {tag} checkout and set XENDIZA_ZYDIS_SOURCE_DIR."
        )

    probe = _git(repo, "rev-parse", "--is-inside-work-tree")
    if probe.returncode != 0 or probe.stdout.strip() != "true":
        raise ReferenceError(
            f"{label} source directory is not a Git checkout: {repo}. "
            f"Expected commit {expected} ({tag})."
        )

    head = _git(repo, "rev-parse", "HEAD")
    observed = head.stdout.strip()
    if head.returncode != 0 or not observed:
        raise ReferenceError(f"cannot read {label} revision from {repo}")
    if observed != expected:
        raise ReferenceError(
            f"{label} revision mismatch: expected {expected} ({tag}), "
            f"observed {observed} in {repo}"
        )

    status = _git(repo, "status", "--porcelain", "--untracked-files=normal")
    if status.returncode != 0:
        raise ReferenceError(f"cannot read {label} working-tree status from {repo}")
    if status.stdout.strip():
        dirty = "\n".join(status.stdout.splitlines()[:20])
        raise ReferenceError(
            f"{label} source tree is dirty: {repo}. "
            f"Commit or remove local changes before running the audit.\n{dirty}"
        )


def _check_table(source: Path, entry: dict, label: str) -> None:
    expected = entry["sha256"].lower()
    path = source / entry["path"]
    try:
        observed = hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as exc:
        raise ReferenceError(f"missing {label} file {path}: {exc}") from exc
    if observed != expected:
        raise ReferenceError(
            f"{label} mismatch: expected sha256 {expected}, "
            f"observed {observed} for {path}"
        )


def verify(source_dir: Path, manifest_path: Path = DEFAULT_MANIFEST) -> dict:
    manifest = load_manifest(manifest_path)
    reference = manifest["reference"]
    zydis = reference["zydis"]
    zycore = reference["zycore"]

    _check_revision(source_dir, "Zydis", zydis["revision"], zydis["tag"])
    _check_revision(
        source_dir / "dependencies" / "zycore",
        "Zycore",
        zycore["revision"],
        zycore["tag"],
    )

    for key, label in (
        ("decoder_tables", "Zydis decoder table"),
        ("instruction_definitions", "Zydis instruction-definition table"),
        ("instruction_encodings", "Zydis instruction-encoding table"),
    ):
        _check_table(source_dir, manifest[key], label)

    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", required=True, type=Path)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    args = parser.parse_args(argv)

    try:
        manifest = verify(args.source_dir, args.manifest)
    except ReferenceError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    zydis = manifest["reference"]["zydis"]
    zycore = manifest["reference"]["zycore"]
    print(
        f"verified Zydis {zydis['tag']} ({zydis['revision']}) and "
        f"Zycore {zycore['tag']} ({zycore['revision']})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
