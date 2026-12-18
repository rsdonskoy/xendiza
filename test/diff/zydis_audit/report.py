"""Deterministic report generation and reconciliation for the Zydis audit."""

from __future__ import annotations

import csv
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .classify import FORM_OUTCOMES


ACTUAL_FIELDS = (
    "status", "raw", "valid", "length", "error", "isa", "is_full",
    "is_isa_only", "opcode", "identity", "operand_count", "operand_tokens",
)


def _api_columns(prefix: str) -> list[str]:
    return [f"{prefix}_{field}" for field in ACTUAL_FIELDS]


REFERENCE_COLUMNS = [
    "reference_status", "reference_length", "reference_mnemonic",
    "reference_visible", "reference_total", "reference_category",
    "reference_isa_set", "reference_operands",
]
EXPECTED_COLUMNS = [
    "expected_tier", "expected_length", "expected_isa", "expected_opcode",
    "expected_operand_count", "expected_operands",
]
ROW_KEYS = [
    "mode_id", "mode", "form_key", "base_key", "bytes", "encoding", "map",
    "opcode_hex", "definition_id", "selectors", "operand_form",
]
INVENTORY_COLUMNS = (
    ROW_KEYS + ["witness_hex", "outcome", "reasons", "affected_fields"]
    + REFERENCE_COLUMNS + EXPECTED_COLUMNS
    + _api_columns("xendiza_c") + _api_columns("xendiza_cpp")
    + _api_columns("xendiza_cpp_bytes")
)
MISSING_COLUMNS = (
    ROW_KEYS + REFERENCE_COLUMNS + EXPECTED_COLUMNS
    + _api_columns("xendiza_c") + _api_columns("xendiza_cpp")
    + _api_columns("xendiza_cpp_bytes")
    + ["reasons", "affected_fields"]
)
MISMATCH_COLUMNS = list(MISSING_COLUMNS)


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


def _api_row(result: dict[str, Any], prefix: str) -> dict[str, Any]:
    row: dict[str, Any] = {}
    if not result:
        return {column: "" for column in _api_columns(prefix)}
    row[f"{prefix}_status"] = xendiza_status_name(result)
    for field in ACTUAL_FIELDS[1:]:
        value = result.get(field, "")
        if field == "operand_tokens":
            value = _join_operands(value)
        row[f"{prefix}_{field}"] = value
    return row


def _reference_row(record: dict[str, Any]) -> dict[str, Any]:
    reference = _reference_dict(record)
    expected = record.get("expected") or {}
    return {
        "reference_status": reference.get("status", ""),
        "reference_length": reference.get("length", ""),
        "reference_mnemonic": reference.get("mnemonic", ""),
        "reference_visible": reference.get("visible", ""),
        "reference_total": reference.get("total", ""),
        "reference_category": reference.get("category", ""),
        "reference_isa_set": reference.get("isa_set", ""),
        "reference_operands": _join_operands(reference.get("operands", [])),
        "expected_tier": record.get("expected_tier") or "",
        "expected_length": expected.get("length", ""),
        "expected_isa": expected.get("isa", ""),
        "expected_opcode": expected.get("opcode", ""),
        "expected_operand_count": (
            len(expected.get("operands", [])) if expected else ""),
        "expected_operands": _join_operands(expected.get("operands", [])),
    }


def _inventory_row(record: dict[str, Any]) -> dict[str, Any]:
    reference = _reference_dict(record)
    row = {
        "mode_id": record.get("mode_id", ""),
        "mode": record.get("mode", ""),
        "form_key": record.get("form_key", ""),
        "base_key": record.get("base_key", ""),
        "bytes": record.get("witness_hex", ""),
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
    }
    row.update(_reference_row(record))
    row.update(_api_row(_actual_dict(record, "c"), "xendiza_c"))
    row.update(_api_row(_actual_dict(record, "cpp"), "xendiza_cpp"))
    row.update(_api_row(_actual_dict(record, "cpp_bytes"), "xendiza_cpp_bytes"))
    return row


def _detail_row(record: dict[str, Any]) -> dict[str, Any]:
    row = {
        "mode_id": record.get("mode_id", ""),
        "mode": record.get("mode", ""),
        "form_key": record.get("form_key", ""),
        "base_key": record.get("base_key", ""),
        "bytes": record.get("witness_hex", ""),
        "encoding": record.get("encoding", ""),
        "map": record.get("map", ""),
        "opcode_hex": record.get("opcode_hex", ""),
        "definition_id": record.get("definition_id", ""),
        "selectors": _join(record.get("selectors", [])),
        "operand_form": record.get("operand_form", ""),
        "reasons": _join(record.get("reasons", [])),
        "affected_fields": _join(record.get("fields", [])),
    }
    row.update(_reference_row(record))
    row.update(_api_row(_actual_dict(record, "c"), "xendiza_c"))
    row.update(_api_row(_actual_dict(record, "cpp"), "xendiza_cpp"))
    row.update(_api_row(_actual_dict(record, "cpp_bytes"), "xendiza_cpp_bytes"))
    return row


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
    by_tier: dict[str, Counter[str]] = defaultdict(Counter)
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
        tier = record.get("expected_tier")
        if outcome == "unresolved":
            if tier is not None:
                errors.append(f"unresolved form has expected tier: {key}")
        elif tier not in ("full", "isa-only"):
            errors.append(f"resolved form has invalid expected tier {tier!r}: {key}")
        else:
            by_tier[tier][outcome] += 1
            if record.get("expected") is None:
                errors.append(f"resolved form lacks expectations: {key}")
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
    tier_sum = sum(sum(counter.values()) for counter in by_tier.values())
    resolved_total = len(records) - totals.get("unresolved", 0)
    if tier_sum != resolved_total:
        errors.append(
            f"expected tier totals {tier_sum} != resolved records {resolved_total}")
    probe_total = len(probes)
    probe_outcomes: Counter[str] = Counter()
    for probe in probes:
        outcome = probe.get("outcome")
        if outcome not in (
            "false-acceptance", "api-divergence", "rejected", "error-mismatch",
            "leaked-success-fields",
        ):
            errors.append(f"invalid probe outcome {outcome!r}")
        probe_outcomes[outcome] += 1
        if bool(probe.get("error_mismatch")) != (outcome == "error-mismatch"):
            errors.append(
                f"probe {probe.get('probe_id')} error_mismatch flag disagrees")
        if bool(probe.get("leaked_success_fields")) != (
                outcome == "leaked-success-fields"):
            errors.append(
                f"probe {probe.get('probe_id')} leaked-success-fields flag disagrees")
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


def input_digest(records, probes) -> str:
    """Include input identities and multiplicities independently of report order."""
    keys = [("form", r["mode"], r["form_key"], r["witness_hex"]) for r in records]
    keys.extend(("probe", p["mode"], p["probe_id"], p["bytes_hex"]) for p in probes)
    return hashlib.sha256(json.dumps(sorted(keys), separators=(",", ":")).encode()).hexdigest()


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
    by_tier: dict[str, Counter[str]] = defaultdict(Counter)
    mode_by_tier: dict[str, dict[str, Counter[str]]] = defaultdict(
        lambda: defaultdict(Counter))
    for record in records:
        outcome = record.get("outcome", "unresolved")
        outcome_counts[outcome] += 1
        mode_id = record.get("mode_id", "")
        mode_counts[mode_id][outcome] += 1
        family_counts[mode_id][_family(record)][outcome] += 1
        tier = record.get("expected_tier")
        if tier in ("full", "isa-only"):
            by_tier[tier][outcome] += 1
            mode_by_tier[mode_id][tier][outcome] += 1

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
        "schema": 2,
        "api_token_format": 2,
        "historical_five_slot": False,
        "provenance": _provenance_summary(provenance),
        "profiles": profiles,
        "summary": {
            "input_sha256": input_digest(records, probes),
            "candidate_count": len(records),
            "outcomes": dict(sorted(outcome_counts.items())),
            "by_tier": {
                tier: dict(sorted(counter.items()))
                for tier, counter in sorted(by_tier.items())
            },
            "by_mode": {
                mode_id: {
                    "candidate_count": sum(counter.values()),
                    "outcomes": dict(sorted(counter.items())),
                    "by_tier": {
                        tier: dict(sorted(tier_counter.items()))
                        for tier, tier_counter in sorted(
                            mode_by_tier[mode_id].items())
                    },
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
                "error_mismatch_count": probe_outcomes.get("error-mismatch", 0),
                "leaked_success_fields_count":
                    probe_outcomes.get("leaked-success-fields", 0),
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
    lines.append(f"- Report schema: {coverage.get('schema', '')}")
    lines.append(f"- Public API token format: {coverage.get('api_token_format', '')}")
    lines.append(
        f"- Historical five-slot result: "
        f"{str(coverage.get('historical_five_slot', False)).lower()}")
    policy = provenance.get("policy", {})
    registries = provenance.get("registries", {})
    if policy:
        lines.append(
            f"- Policy: {policy.get('version', '')} "
            f"(sha256 {policy.get('sha256', '')})")
    if registries:
        lines.append(
            "- Registries: "
            + ", ".join(
                f"{name} {item.get('version', '')} "
                f"(sha256 {item.get('sha256', '')})"
                for name, item in sorted(registries.items())))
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
    lines.append("## By expected tier")
    lines.append("")
    lines.append("| Tier | " + " | ".join(FORM_OUTCOMES) + " |")
    lines.append("| --- | " + " | ".join("---:" for _ in FORM_OUTCOMES) + " |")
    for tier, outcomes in summary.get("by_tier", {}).items():
        lines.append(
            f"| {tier} | "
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
    lines.append(
        f"- Wrong error classifications: "
        f"{probe_summary.get('error_mismatch_count', 0)}")
    lines.append(
        f"- Leaked success fields: "
        f"{probe_summary.get('leaked_success_fields_count', 0)}")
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
