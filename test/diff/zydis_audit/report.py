"""Deterministic report generation and reconciliation for the Zydis audit."""

from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .classify import FORM_OUTCOMES


INVENTORY_COLUMNS = [
    "mode_id", "mode", "form_key", "base_key", "encoding", "map", "opcode_hex",
    "definition_id", "selectors", "operand_form", "witness_hex", "outcome",
    "reasons", "affected_fields", "reference_status", "reference_length",
    "reference_mnemonic", "reference_visible", "reference_total",
    "reference_category", "reference_isa_set", "reference_operands",
    "xendiza_c_status", "xendiza_c_raw", "xendiza_c_valid",
    "xendiza_c_length", "xendiza_c_error", "xendiza_c_opcode",
    "xendiza_c_operand_count", "xendiza_c_mnemonic", "xendiza_c_operands",
    "xendiza_cpp_status", "xendiza_cpp_raw", "xendiza_cpp_valid",
    "xendiza_cpp_length", "xendiza_cpp_error", "xendiza_cpp_opcode",
    "xendiza_cpp_operand_count", "xendiza_cpp_mnemonic",
    "xendiza_cpp_operands",
]

MISSING_COLUMNS = [
    "mode_id", "mode", "form_key", "bytes", "encoding", "map", "opcode_hex",
    "definition_id", "selectors", "operand_form", "reference_status",
    "reference_length", "reference_mnemonic", "reference_operands",
    "xendiza_c_status", "xendiza_c_raw", "xendiza_c_valid",
    "xendiza_c_length", "xendiza_c_error", "xendiza_cpp_status",
    "xendiza_cpp_raw", "xendiza_cpp_valid", "xendiza_cpp_length",
    "xendiza_cpp_error", "reasons", "affected_fields",
]

MISMATCH_COLUMNS = [
    "mode_id", "mode", "form_key", "bytes", "encoding", "map", "opcode_hex",
    "definition_id", "selectors", "operand_form", "reference_status",
    "reference_length", "reference_mnemonic", "reference_operands",
    "xendiza_c_status", "xendiza_c_raw", "xendiza_c_valid",
    "xendiza_c_length", "xendiza_c_error", "xendiza_c_mnemonic",
    "xendiza_c_operands", "xendiza_cpp_status", "xendiza_cpp_raw",
    "xendiza_cpp_valid", "xendiza_cpp_length", "xendiza_cpp_error",
    "xendiza_cpp_mnemonic", "xendiza_cpp_operands", "reasons",
    "affected_fields",
]


def xendiza_status_name(result: dict[str, Any]) -> str:
    valid = bool(result.get("valid", result.get("ok", False)))
    error = int(result.get("error", 0))
    if valid and error == 0:
        return "OK"
    if error == 0:
        return "UNKNOWN_ERROR"
    return {
        0xE0: "UNKNOWN_ERROR",
        0xE1: "INSUFFICIENT_BUFFER",
        0xE2: "UNDEFINED_INSTRUCTION",
        0xE3: "UNIMPLEMENTED_DISASM",
    }.get(error, f"ERROR_0x{error:02x}")


def _reference_dict(record: dict[str, Any]) -> dict[str, Any]:
    return record.get("reference") or {}


def _actual_dict(record: dict[str, Any], api: str) -> dict[str, Any]:
    return record.get(api) or {}


def _join(values: Any) -> str:
    if values is None:
        return ""
    if isinstance(values, (list, tuple)):
        return ";".join(str(value) for value in values)
    return str(values)


def _join_operands(values: Any) -> str:
    if not values:
        return ""
    return ",".join(str(value) for value in values)


def _inventory_row(record: dict[str, Any]) -> dict[str, Any]:
    reference = _reference_dict(record)
    c_result = _actual_dict(record, "c")
    cpp_result = _actual_dict(record, "cpp")
    return {
        "mode_id": record.get("mode_id", ""),
        "mode": record.get("mode", ""),
        "form_key": record.get("form_key", ""),
        "base_key": record.get("base_key", ""),
        "encoding": record.get("encoding", ""),
        "map": record.get("map", ""),
        "opcode_hex": record.get("opcode_hex", ""),
        "definition_id": record.get("definition_id", ""),
        "selectors": _join(record.get("selectors", [])),
        "operand_form": record.get("operand_form", ""),
        "witness_hex": record.get("witness_hex", ""),
        "outcome": record.get("outcome", ""),
        "reasons": _join(record.get("reasons", [])),
        "affected_fields": _join(record.get("fields", [])),
        "reference_status": reference.get("status", ""),
        "reference_length": reference.get("length", ""),
        "reference_mnemonic": reference.get("mnemonic", ""),
        "reference_visible": reference.get("visible", ""),
        "reference_total": reference.get("total", ""),
        "reference_category": reference.get("category", ""),
        "reference_isa_set": reference.get("isa_set", ""),
        "reference_operands": _join_operands(reference.get("operands", [])),
        "xendiza_c_status": xendiza_status_name(c_result) if c_result else "",
        "xendiza_c_raw": c_result.get("raw", ""),
        "xendiza_c_valid": c_result.get("valid", c_result.get("ok", "")),
        "xendiza_c_length": c_result.get("length", ""),
        "xendiza_c_error": c_result.get("error", ""),
        "xendiza_c_opcode": c_result.get("opcode", ""),
        "xendiza_c_operand_count": c_result.get("operand_count", ""),
        "xendiza_c_mnemonic": c_result.get("mnemonic", ""),
        "xendiza_c_operands": _join_operands(c_result.get("operands", [])),
        "xendiza_cpp_status": xendiza_status_name(cpp_result) if cpp_result else "",
        "xendiza_cpp_raw": cpp_result.get("raw", ""),
        "xendiza_cpp_valid": cpp_result.get("valid", cpp_result.get("ok", "")),
        "xendiza_cpp_length": cpp_result.get("length", ""),
        "xendiza_cpp_error": cpp_result.get("error", ""),
        "xendiza_cpp_opcode": cpp_result.get("opcode", ""),
        "xendiza_cpp_operand_count": cpp_result.get("operand_count", ""),
        "xendiza_cpp_mnemonic": cpp_result.get("mnemonic", ""),
        "xendiza_cpp_operands": _join_operands(cpp_result.get("operands", [])),
    }


def _detail_row(record: dict[str, Any]) -> dict[str, Any]:
    reference = _reference_dict(record)
    c_result = _actual_dict(record, "c")
    cpp_result = _actual_dict(record, "cpp")
    return {
        "mode_id": record.get("mode_id", ""),
        "mode": record.get("mode", ""),
        "form_key": record.get("form_key", ""),
        "bytes": record.get("witness_hex", ""),
        "encoding": record.get("encoding", ""),
        "map": record.get("map", ""),
        "opcode_hex": record.get("opcode_hex", ""),
        "definition_id": record.get("definition_id", ""),
        "selectors": _join(record.get("selectors", [])),
        "operand_form": record.get("operand_form", ""),
        "reference_status": reference.get("status", ""),
        "reference_length": reference.get("length", ""),
        "reference_mnemonic": reference.get("mnemonic", ""),
        "reference_operands": _join_operands(reference.get("operands", [])),
        "xendiza_c_status": xendiza_status_name(c_result) if c_result else "",
        "xendiza_c_raw": c_result.get("raw", ""),
        "xendiza_c_valid": c_result.get("valid", c_result.get("ok", "")),
        "xendiza_c_length": c_result.get("length", ""),
        "xendiza_c_error": c_result.get("error", ""),
        "xendiza_c_mnemonic": c_result.get("mnemonic", ""),
        "xendiza_c_operands": _join_operands(c_result.get("operands", [])),
        "xendiza_cpp_status": xendiza_status_name(cpp_result) if cpp_result else "",
        "xendiza_cpp_raw": cpp_result.get("raw", ""),
        "xendiza_cpp_valid": cpp_result.get("valid", cpp_result.get("ok", "")),
        "xendiza_cpp_length": cpp_result.get("length", ""),
        "xendiza_cpp_error": cpp_result.get("error", ""),
        "xendiza_cpp_mnemonic": cpp_result.get("mnemonic", ""),
        "xendiza_cpp_operands": _join_operands(cpp_result.get("operands", [])),
        "reasons": _join(record.get("reasons", [])),
        "affected_fields": _join(record.get("fields", [])),
    }


def _family(record: dict[str, Any]) -> str:
    reference = _reference_dict(record)
    if reference.get("status") == "OK" and reference.get("category"):
        return str(reference["category"])
    return "UNRESOLVED"


def reconcile(
    records: list[dict[str, Any]],
    probes: list[dict[str, Any]],
    exclusions: list[dict[str, Any]] | None = None,
) -> list[str]:
    errors: list[str] = []
    seen_keys: set[str] = set()
    totals: Counter[str] = Counter()
    by_mode: dict[str, Counter[str]] = defaultdict(Counter)
    by_family: dict[str, dict[str, Counter[str]]] = defaultdict(
        lambda: defaultdict(Counter))
    for record in records:
        key = record.get("form_key")
        if not key:
            errors.append("record without form_key")
            continue
        if key in seen_keys:
            errors.append(f"duplicate form_key: {key}")
        seen_keys.add(key)
        outcome = record.get("outcome")
        if outcome not in FORM_OUTCOMES:
            errors.append(f"invalid outcome {outcome!r} for {key}")
            continue
        totals[outcome] += 1
        mode_id = record.get("mode_id", "")
        by_mode[mode_id][outcome] += 1
        by_family[mode_id][_family(record)][outcome] += 1
    if sum(totals.values()) != len(records):
        errors.append(
            f"outcome totals {sum(totals.values())} != records {len(records)}")
    for mode_id, counter in by_mode.items():
        if sum(counter.values()) != len(
                [r for r in records if r.get("mode_id") == mode_id]):
            errors.append(f"mode totals mismatch for {mode_id}")
        family_sum = sum(sum(c.values()) for c in by_family[mode_id].values())
        if family_sum != sum(counter.values()):
            errors.append(f"family totals mismatch for {mode_id}")
    probe_total = len(probes)
    probe_outcomes: Counter[str] = Counter()
    for probe in probes:
        outcome = probe.get("outcome")
        if outcome not in ("false-acceptance", "api-divergence", "rejected"):
            errors.append(f"invalid probe outcome {outcome!r}")
        probe_outcomes[outcome] += 1
        if probe.get("reference", {}).get("status") == "OK":
            errors.append(
                f"negative probe {probe.get('probe_id')} was accepted by reference")
    if sum(probe_outcomes.values()) != probe_total:
        errors.append("probe outcome totals mismatch")
    if exclusions is not None:
        for exclusion in exclusions:
            if not exclusion.get("reason"):
                errors.append("exclusion without reason")
    return errors


def _provenance_summary(provenance: dict[str, Any]) -> dict[str, Any]:
    return provenance


def build_coverage_json(
    records: list[dict[str, Any]],
    probes: list[dict[str, Any]],
    exclusions: list[dict[str, Any]],
    provenance: dict[str, Any],
    profiles: list[dict[str, Any]],
) -> dict[str, Any]:
    outcome_counts: Counter[str] = Counter()
    mode_counts: dict[str, Counter[str]] = defaultdict(Counter)
    family_counts: dict[str, dict[str, Counter[str]]] = defaultdict(
        lambda: defaultdict(Counter))
    for record in records:
        outcome = record.get("outcome", "unresolved")
        outcome_counts[outcome] += 1
        mode_id = record.get("mode_id", "")
        mode_counts[mode_id][outcome] += 1
        family_counts[mode_id][_family(record)][outcome] += 1

    exclusion_reasons: Counter[str] = Counter(
        exclusion.get("reason", "unknown") for exclusion in exclusions)
    probe_outcomes: Counter[str] = Counter()
    probe_kinds: Counter[str] = Counter()
    probe_status: Counter[str] = Counter()
    false_acceptance: list[dict[str, Any]] = []
    for probe in probes:
        probe_outcomes[probe.get("outcome", "")] += 1
        probe_kinds[probe.get("kind", "")] += 1
        reference = probe.get("reference") or {}
        probe_status[reference.get("status", "missing")] += 1
        if probe.get("false_acceptance"):
            false_acceptance.append({
                "probe_id": probe.get("probe_id"),
                "kind": probe.get("kind"),
                "mode_id": probe.get("mode_id"),
                "bytes": probe.get("bytes_hex", ""),
                "reference_status": reference.get("status"),
                "xendiza_c_length": (probe.get("c") or {}).get("length"),
                "xendiza_cpp_length": (probe.get("cpp") or {}).get("length"),
                "api_divergent": probe.get("api_divergent", False),
            })
    unresolved = [
        {
            "mode_id": record.get("mode_id"),
            "form_key": record.get("form_key"),
            "base_key": record.get("base_key"),
            "encoding": record.get("encoding"),
            "selectors": record.get("selectors", []),
            "reasons": record.get("reasons", []),
        }
        for record in records if record.get("outcome") == "unresolved"
    ]
    return {
        "schema": 1,
        "provenance": _provenance_summary(provenance),
        "profiles": profiles,
        "summary": {
            "candidate_count": len(records),
            "outcomes": dict(sorted(outcome_counts.items())),
            "by_mode": {
                mode_id: {
                    "candidate_count": sum(counter.values()),
                    "outcomes": dict(sorted(counter.items())),
                    "by_family": {
                        family: dict(sorted(counter.items()))
                        for family, counter in sorted(
                            family_counts[mode_id].items())
                    },
                }
                for mode_id, counter in sorted(mode_counts.items())
            },
            "excluded_branches": len(exclusions),
            "excluded_by_reason": dict(sorted(exclusion_reasons.items())),
            "exclusions": exclusions,
            "unresolved": unresolved,
            "negative_probes": {
                "total": len(probes),
                "outcomes": dict(sorted(probe_outcomes.items())),
                "by_kind": dict(sorted(probe_kinds.items())),
                "reference_status": dict(sorted(probe_status.items())),
                "false_acceptance_count": len(false_acceptance),
                "false_acceptances": false_acceptance,
            },
        },
    }


def build_coverage_markdown(
    coverage: dict[str, Any],
    records: list[dict[str, Any]],
    probes: list[dict[str, Any]],
) -> str:
    provenance = coverage["provenance"]
    summary = coverage["summary"]
    zydis = provenance.get("zydis", {})
    zycore = provenance.get("zycore", {})
    xendiza = provenance.get("xendiza", {})
    lines: list[str] = []
    lines.append("# Zydis decode coverage audit")
    lines.append("")
    lines.append("## Provenance")
    lines.append("")
    lines.append(f"- Zydis: {zydis.get('version')} ({zydis.get('revision')})")
    lines.append(f"- Zycore: {zycore.get('version')} ({zycore.get('revision')})")
    lines.append(
        f"- Xendiza: {xendiza.get('revision', 'unknown')}"
        f"{' (dirty)' if xendiza.get('dirty') else ''}")
    lines.append(f"- Profiles: {', '.join(p.get('id', '') for p in coverage.get('profiles', []))}")
    lines.append(
        f"- Mapping version: {provenance.get('normalization_version', '')}")
    lines.append(f"- Seed: {provenance.get('seed', '')}")
    lines.append("")
    lines.append("## Candidate outcomes")
    lines.append("")
    lines.append("| Outcome | Count |")
    lines.append("| --- | ---: |")
    for outcome in FORM_OUTCOMES:
        lines.append(
            f"| {outcome} | {summary.get('outcomes', {}).get(outcome, 0)} |")
    lines.append(f"| **Total** | **{summary.get('candidate_count', 0)}** |")
    lines.append("")
    lines.append("## By mode")
    lines.append("")
    lines.append("| Mode | Total | " + " | ".join(FORM_OUTCOMES) + " |")
    lines.append("| --- | ---: | " + " | ".join("---:" for _ in FORM_OUTCOMES) + " |")
    for mode_id, info in summary.get("by_mode", {}).items():
        outcomes = info.get("outcomes", {})
        lines.append(
            f"| {mode_id} | {info.get('candidate_count', 0)} | "
            + " | ".join(str(outcomes.get(outcome, 0))
                         for outcome in FORM_OUTCOMES) + " |")
    lines.append("")
    lines.append("## By instruction family")
    lines.append("")
    lines.append(
        "| Mode | Family | Total | " + " | ".join(FORM_OUTCOMES) + " |")
    lines.append(
        "| --- | --- | ---: | " + " | ".join("---:" for _ in FORM_OUTCOMES) + " |")
    for mode_id, info in summary.get("by_mode", {}).items():
        for family, outcomes in info.get("by_family", {}).items():
            total = sum(outcomes.values())
            lines.append(
                f"| {mode_id} | {family} | {total} | "
                + " | ".join(str(outcomes.get(outcome, 0))
                             for outcome in FORM_OUTCOMES) + " |")
    lines.append("")
    lines.append("## Exclusions")
    lines.append("")
    lines.append(
        f"- Excluded decoder-tree/constraint branches: "
        f"{summary.get('excluded_branches', 0)}")
    for reason, count in summary.get("excluded_by_reason", {}).items():
        lines.append(f"- `{reason}`: {count}")
    lines.append("")
    lines.append("## Unresolved forms")
    lines.append("")
    unresolved = summary.get("unresolved", [])
    if unresolved:
        lines.append(
            "Unresolved forms remain in the candidate denominator. "
            "Investigate the witness or mark an explicit exclusion.")
        lines.append("")
        for item in unresolved:
            lines.append(
                f"- `{item.get('form_key')}`"
                f" ({', '.join(item.get('reasons', []))})")
    else:
        lines.append("None.")
    lines.append("")
    lines.append("## Negative probes")
    lines.append("")
    probe_summary = summary.get("negative_probes", {})
    lines.append(
        f"- Reference-rejected probes: {probe_summary.get('total', 0)}")
    lines.append(
        f"- False acceptances: {probe_summary.get('false_acceptance_count', 0)}")
    for key, value in probe_summary.get("outcomes", {}).items():
        lines.append(f"- Probe outcome `{key}`: {value}")
    for key, value in probe_summary.get("by_kind", {}).items():
        lines.append(f"- Probe kind `{key}`: {value}")
    for key, value in probe_summary.get("reference_status", {}).items():
        lines.append(f"- Reference status `{key}`: {value}")
    false_acceptances = probe_summary.get("false_acceptances", [])
    if false_acceptances:
        lines.append("")
        lines.append("### False acceptances")
        for example in false_acceptances[:50]:
            lines.append(
                f"- {example.get('probe_id')}: {example.get('bytes')} "
                f"(reference {example.get('reference_status')}, "
                f"C length {example.get('xendiza_c_length')}, "
                f"C++ length {example.get('xendiza_cpp_length')})")
    lines.append("")
    return "\n".join(lines)


def _write_csv(path: Path, columns: list[str], rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=columns, lineterminator="\n",
                                extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def write_reports(
    output_dir: Path,
    records: list[dict[str, Any]],
    probes: list[dict[str, Any]],
    exclusions: list[dict[str, Any]],
    provenance: dict[str, Any],
    profiles: list[dict[str, Any]],
    mode_order: list[str] | None = None,
) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    order = {mode_id: index for index, mode_id in enumerate(mode_order or [])}
    sorted_records = sorted(
        records,
        key=lambda record: (
            order.get(record.get("mode_id", ""), 999),
            record.get("base_key", ""),
            record.get("form_key", ""),
        ),
    )
    sorted_probes = sorted(probes, key=lambda probe: probe.get("probe_id", ""))
    coverage = build_coverage_json(sorted_records, sorted_probes, exclusions,
                                   provenance, profiles)
    inventory_rows = [_inventory_row(record) for record in sorted_records]
    missing_rows = [_detail_row(record) for record in sorted_records
                    if record.get("outcome") == "missing"]
    mismatch_rows = [_detail_row(record) for record in sorted_records
                     if record.get("outcome") == "mismatch"]
    _write_csv(output_dir / "zydis_inventory.csv", INVENTORY_COLUMNS,
               inventory_rows)
    _write_csv(output_dir / "missing.csv", MISSING_COLUMNS, missing_rows)
    _write_csv(output_dir / "mismatch.csv", MISMATCH_COLUMNS, mismatch_rows)
    with (output_dir / "coverage.json").open(
            "w", encoding="utf-8", newline="\n") as file:
        json.dump(coverage, file, indent=2, sort_keys=True)
        file.write("\n")
    markdown = build_coverage_markdown(coverage, sorted_records, sorted_probes)
    (output_dir / "coverage.md").write_text(markdown, encoding="utf-8",
                                            newline="\n")
    return coverage
