#!/usr/bin/env python3
"""Strict public-API checker for test/data/vex_avx_inventory.csv.

The legacy/VEX inventory exposes the generated public contract only: accepted
vector forms are ISA-only descriptors, so the checker compares length and ISA
id and rejects any error (including the retired E3 code).  Invalid rows compare
the exact public error code.
"""

import argparse
import csv
import json
import os
import sys
from pathlib import Path

from audit_zydis import check_public_word, run_harness_batch
from zydis_audit.tables import AuditError

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
DEFAULT_CSV = ROOT / "test" / "data" / "vex_avx_inventory.csv"
ISA_REGISTRY = ROOT / "test" / "data" / "zydis_descriptor_isa_registry.json"

ERROR_CODES = {
    "OK": 0,
    "INSUFFICIENT_BUFFER": 0xE1,
    "UNDEFINED_INSTRUCTION": 0xE2,
}


def find_harness() -> Path:
    candidates = []
    env = os.environ.get("XENDIZA_DIFF_HARNESS")
    if env:
        candidates.append(Path(env))
    candidates += [
        ROOT / "build-audit-ninja" / "xendiza_diff_harness.exe",
        ROOT / "build" / "Release" / "xendiza_diff_harness.exe",
        HERE / "out" / "harness.exe",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("xendiza_diff_harness executable not found")


def hex_bytes(text: str) -> list[int]:
    return [int(part, 16) for part in text.split() if part]


def load_isa_ids(path: Path) -> dict[str, int]:
    registry = json.loads(path.read_text(encoding="utf-8"))
    return {item["name"]: item["id"] for item in registry["assignments"]}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--inventory", type=Path, default=DEFAULT_CSV)
    parser.add_argument("--harness", type=Path)
    parser.add_argument("--summary-only", action="store_true")
    args = parser.parse_args()

    csv_path = args.inventory
    if not csv_path.is_file():
        print(f"ERROR: inventory not found: {csv_path}", file=sys.stderr)
        return 1
    try:
        harness = args.harness or find_harness()
    except FileNotFoundError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    isa_ids = load_isa_ids(ISA_REGISTRY)

    rows: list[dict] = []
    with csv_path.open(encoding="utf-8-sig", newline="") as handle:
        for row_num, row in enumerate(csv.DictReader(handle), start=2):
            first = next(iter(row.values()), "")
            if not first or first.lstrip().startswith("#"):
                continue
            modes = []
            if row["modes"] in ("32", "both"):
                modes.append(32)
            if row["modes"] in ("64", "both"):
                modes.append(64)
            if not modes:
                print(f"ERROR: row {row_num}: invalid mode", file=sys.stderr)
                return 1
            for mode in modes:
                request_id = f"r{row_num}m{mode}"
                rows.append({
                    "row": row_num,
                    "mode": mode,
                    "request_id": request_id,
                    "bytes": hex_bytes(row["bytes"]),
                    "class": row["class"],
                    "error": row["error"],
                    "length": int(row["length"]) if row["length"].strip() else None,
                    "isa": row["isa"],
                })

    queries = [(row["request_id"], row["mode"], bytes(row["bytes"])) for row in rows]
    if not queries:
        print("ERROR: empty inventory", file=sys.stderr)
        return 1
    if csv_path.resolve() == DEFAULT_CSV and len(queries) != 1619:
        print(f"ERROR: expected 1619 pinned VEX cases, got {len(queries)}", file=sys.stderr)
        return 1
    try:
        outputs = run_harness_batch(harness, queries)
    except AuditError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    errors = 0
    checked = len(rows)
    for row in rows:
        where = f"row {row['row']} mode={row['mode']}"
        try:
            if row["class"] == "invalid":
                code = ERROR_CODES.get(row["error"])
                if not code:
                    raise AuditError(f"{where}: invalid error {row['error']!r}")
                expected = code << 8
            elif row["class"] == "supported":
                isa = isa_ids.get(row["isa"])
                if not isa or not 1 <= (row["length"] or 0) <= 15:
                    raise AuditError(f"{where}: invalid ISA or length")
                expected = (isa << 8) | row["length"]
            else:
                raise AuditError(f"{where}: unknown class {row['class']!r}")
            check_public_word(outputs[row["request_id"]], expected, where)
        except AuditError as error:
            print(f"ERROR: {error}", file=sys.stderr)
            errors += 1

    print(f"Checked {checked} vectors ({csv_path}); errors={errors}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
