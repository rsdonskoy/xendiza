#!/usr/bin/env python3
"""Run the pinned Zydis decode-coverage audit."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from zydis_audit import verify_reference
from zydis_audit.classify import (
    FORM_OUTCOMES,
    api_results_agree,
    classify_form,
    classify_probe,
)
from zydis_audit.forms import LeafCandidate, build_leaf_candidates
from zydis_audit.normalize import (
    NORMALIZATION_VERSION,
    reference_operand_form,
)
from zydis_audit.probes import (
    boundary_candidates,
    candidate_probes_for_forms,
    select_negative_probes,
)
from zydis_audit.report import reconcile, write_reports
from zydis_audit.tables import AuditError, load_tables
from zydis_audit.witness import (
    EncodingInfo,
    generate_witness_variants,
    parse_encoding_infos,
)


def _baseline_view(summary: dict[str, Any]) -> dict[str, Any]:
    """Select the durable five-slot result fields for baseline comparison."""
    return {
        "candidate_count": summary["candidate_count"],
        "outcomes": summary["outcomes"],
        "by_mode": {
            mode_id: {
                "candidate_count": info["candidate_count"],
                "outcomes": info["outcomes"],
            }
            for mode_id, info in summary["by_mode"].items()
        },
        "excluded_branches": summary["excluded_branches"],
        "excluded_by_reason": summary["excluded_by_reason"],
        "negative_probes": {
            key: summary["negative_probes"][key]
            for key in (
                "total", "by_kind", "outcomes", "reference_status",
                "false_acceptance_count",
            )
        },
    }


def _baseline_differences(previous: Any, current: Any,
                          prefix: str = "") -> list[dict[str, Any]]:
    if isinstance(previous, dict) and isinstance(current, dict):
        differences: list[dict[str, Any]] = []
        for key in sorted(set(previous) | set(current)):
            name = f"{prefix}.{key}" if prefix else key
            if key not in previous:
                differences.append({
                    "field": name, "change": "added",
                    "previous": None, "current": current[key],
                })
            elif key not in current:
                differences.append({
                    "field": name, "change": "removed",
                    "previous": previous[key], "current": None,
                })
            else:
                differences.extend(
                    _baseline_differences(previous[key], current[key], name))
        return differences
    if previous != current:
        return [{
            "field": prefix, "change": "changed",
            "previous": previous, "current": current,
        }]
    return []
def profile_mode(profile: dict[str, Any]) -> int:
    machine_mode = profile.get("machine_mode", "")
    if machine_mode.endswith("LEGACY_32"):
        return 32
    if machine_mode.endswith("LONG_64"):
        return 64
    raise AuditError(f"unsupported profile machine mode: {machine_mode}")


def _run_helper(
    executable: Path,
    lines: list[str],
    timeout: int,
    extra_args: tuple[str, ...] = (),
) -> list[str]:
    if not lines:
        return []
    try:
        process = subprocess.run(
            [str(executable), *extra_args],
            input="\n".join(lines) + "\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout,
        )
    except OSError as exc:
        raise AuditError(f"cannot run {executable}: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise AuditError(f"{executable.name} timed out after {timeout}s") from exc
    if process.returncode != 0:
        tail = (process.stderr or "").strip()
        raise AuditError(
            f"{executable.name} failed with exit code {process.returncode}: {tail}")
    return process.stdout.splitlines()


def run_trace_batch(
    executable: Path,
    queries: list[tuple[str, int, bytes]],
    timeout: int = 600,
) -> dict[str, dict[str, Any]]:
    lines = [f"{qid}\t{mode}\t{data.hex()}" for qid, mode, data in queries]
    results: dict[str, dict[str, Any]] = {}
    for line in _run_helper(executable, lines, timeout):
        parts = line.split("\t")
        if len(parts) < 7:
            raise AuditError(f"malformed trace output: {line!r}")
        qid = parts[0]
        results[qid] = {
            "status": parts[1],
            "length": int(parts[2]),
            "encoding": parts[3],
            "definition_id": int(parts[4]),
            "trace_count": int(parts[5]),
            "fallback_count": int(parts[6]),
        }
    return results


def run_reference_batch(
    executable: Path,
    queries: list[tuple[str, int, bytes]],
    timeout: int = 600,
) -> dict[str, dict[str, Any]]:
    lines = [f"{qid}\t{mode}\t{data.hex()}" for qid, mode, data in queries]
    results: dict[str, dict[str, Any]] = {}
    for line in _run_helper(executable, lines, timeout):
        parts = line.split("\t")
        if len(parts) < 10:
            raise AuditError(f"malformed reference output: {line!r}")
        results[parts[0]] = {
            "status": parts[1],
            "length": int(parts[2]),
            "mnemonic": parts[3],
            "visible": int(parts[4]),
            "total": int(parts[5]),
            "category": parts[6],
            "isa_set": parts[7],
            "operands": [op for op in parts[8].split(",") if op],
            "modrm_offset": int(parts[9]),
        }
    return results


def _actual_result(
    raw_text: str,
    valid_text: str,
    length_text: str,
    error_text: str,
    opcode_text: str,
    operand_count_text: str,
    operands_text: str,
    mnemonic: str,
) -> dict[str, Any]:
    valid = bool(int(valid_text))
    length = int(length_text)
    error = int(error_text)
    operand_count = int(operand_count_text)
    operands = [op for op in operands_text.split(",") if op]
    return {
        "raw": int(raw_text, 16),
        "valid": valid,
        "ok": valid,
        "length": length,
        "error": error,
        "opcode": int(opcode_text),
        "operand_count": operand_count,
        "operands": operands,
        "mnemonic": mnemonic,
    }


def run_harness_batch(
    executable: Path,
    queries: list[tuple[str, int, bytes]],
    timeout: int = 600,
) -> dict[str, dict[str, Any]]:
    lines = [f"{mode}\t{data.hex()}\t{qid}" for qid, mode, data in queries]
    results: dict[str, dict[str, Any]] = {}
    for line in _run_helper(executable, lines, timeout, ("--single",)):
        parts = line.split("\t")
        if len(parts) < 18:
            raise AuditError(f"malformed harness output: {line!r}")
        c_result = _actual_result(
            parts[1], parts[2], parts[3], parts[4], parts[5], parts[6],
            parts[8], parts[7])
        cpp_result = _actual_result(
            parts[9], parts[10], parts[11], parts[12], parts[13], parts[14],
            parts[16], parts[15])
        harness_agree = bool(int(parts[17]))
        for api_name, result in (("C", c_result), ("C++", cpp_result)):
            if result["valid"] and (result["error"] != 0
                                    or not 1 <= result["length"] <= 15):
                raise AuditError(
                    f"harness {api_name} result has inconsistent success fields "
                    f"for {parts[0]}: {line}")
            if not result["valid"] and result["length"] != 0:
                raise AuditError(
                    f"harness {api_name} error result has nonzero length for "
                    f"{parts[0]}: {line}")
            if not result["valid"] and result["error"] == 0:
                raise AuditError(
                    f"harness {api_name} error result has zero error code for "
                    f"{parts[0]}: {line}")
            if result["operand_count"] > 5:
                raise AuditError(
                    f"harness {api_name} result has too many operands for "
                    f"{parts[0]}: {line}")
        computed_agree = api_results_agree(c_result, cpp_result)
        if harness_agree != computed_agree:
            raise AuditError(
                f"harness API agreement column disagrees for {parts[0]}")
        results[parts[0]] = {
            "c": c_result,
            "cpp": cpp_result,
            "api_agree": harness_agree,
        }
    return results


def _resolve_candidates(
    candidates: list[LeafCandidate],
    encoding_infos: list[EncodingInfo],
    trace_tool: Path,
    profile_id: str,
) -> tuple[dict[int, list[bytes]], dict[int, str]]:
    resolved: dict[int, list[bytes]] = {}
    failures: dict[int, str] = {}
    for level in range(4):
        pending = [index for index in range(len(candidates))
                   if index not in resolved]
        if not pending:
            break
        queries: list[tuple[str, int, bytes]] = []
        query_by_candidate: dict[int, list[str]] = {}
        witness_by_query: dict[str, bytes] = {}
        for index in pending:
            candidate = candidates[index]
            info = encoding_infos[candidate.definition_encoding_class]
            for variant_index, witness in enumerate(
                    generate_witness_variants(
                        candidate, info, level=level, explore_widths=True)):
                query_id = f"{profile_id}:{level}:{index}:{variant_index}"
                queries.append((query_id, candidate.mode, witness))
                witness_by_query[query_id] = witness
                query_by_candidate.setdefault(index, []).append(query_id)
        if not queries:
            for index in pending:
                failures.setdefault(index, "no-witness-candidate")
            continue
        trace_results = run_trace_batch(trace_tool, queries)
        for index in pending:
            candidate = candidates[index]
            wanted_fallback = any(
                filter_name == "MANDATORY_PREFIX" and branch == 0
                for filter_name, branch in candidate.path)
            reason = failures.get(index, "no-witness-candidate")
            verified: list[bytes] = []
            for query_id in query_by_candidate.get(index, []):
                result = trace_results.get(query_id)
                if result is None:
                    reason = "trace-helper-no-result"
                    continue
                if result["status"] != "OK":
                    reason = f"trace-status:{result['status']}"
                    continue
                if result["encoding"] != candidate.encoding:
                    reason = "witness-selected-different-encoding"
                    continue
                if result["definition_id"] != candidate.definition_id:
                    reason = "witness-selected-different-definition"
                    continue
                if bool(result["fallback_count"]) != wanted_fallback:
                    reason = ("mandatory-fallback-not-taken" if wanted_fallback
                              else "unexpected-mandatory-fallback")
                    continue
                witness = witness_by_query[query_id]
                if witness not in verified:
                    verified.append(witness)
            if verified:
                resolved[index] = verified
            failures[index] = reason
    return resolved, failures


def _git_provenance() -> dict[str, Any]:
    try:
        revision = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
            capture_output=True, text=True, encoding="utf-8",
        ).stdout.strip()
        status = subprocess.run(
            ["git", "-C", str(ROOT), "status", "--porcelain"],
            capture_output=True, text=True, encoding="utf-8",
        ).stdout
        if not revision:
            raise RuntimeError("empty git revision")
        return {"revision": revision, "dirty": bool(status.strip())}
    except (OSError, RuntimeError):
        return {"revision": "unknown", "dirty": True}


def _find_harness(build_dir: Path, explicit: Path | None) -> Path:
    if explicit is not None:
        if explicit.is_file():
            return explicit
        raise AuditError(f"harness executable not found: {explicit}")
    candidates = [
        path for path in build_dir.rglob("xendiza_diff_harness*")
        if path.is_file() and path.name in (
            "xendiza_diff_harness", "xendiza_diff_harness.exe")
    ]
    if not candidates:
        raise AuditError(
            f"xendiza_diff_harness not found under {build_dir}; build the "
            "xendiza_diff_harness target first")
    return sorted(candidates, key=lambda path: (len(path.parts), str(path)))[0]


def _find_helper(helper_dir: Path, name: str) -> Path:
    for candidate in (helper_dir / name, helper_dir / f"{name}.exe"):
        if candidate.is_file():
            return candidate
    raise AuditError(
        f"{name} not found in {helper_dir}; reconfigure with "
        "XENDIZA_BUILD_ZYDIS_AUDIT=ON and build the audit targets")


def _resolve_source_dir(args: argparse.Namespace, audit_dir: Path) -> Path:
    if args.source_dir is not None:
        return args.source_dir.resolve()
    config_path = audit_dir / "source-dir.txt"
    if config_path.is_file():
        text = config_path.read_text(encoding="utf-8").strip()
        if text:
            return Path(text).resolve()
    raise AuditError(
        "Zydis source directory unknown: pass --source-dir or build the audit "
        "helpers from a configured audit build directory")


def _annotate_exclusions(
    exclusions: list[dict[str, Any]],
    profile: dict[str, Any],
) -> list[dict[str, Any]]:
    mode = profile_mode(profile)
    annotated: list[dict[str, Any]] = []
    for exclusion in exclusions:
        item = dict(exclusion)
        item["mode"] = mode
        item["mode_id"] = profile["id"]
        path = item.get("path")
        if path is not None:
            item["path"] = [
                [str(filter_name), int(index)] for filter_name, index in path]
        annotated.append(item)
    return annotated


def audit_exit_code(
    records: list[dict[str, Any]],
    probes: list[dict[str, Any]],
) -> int:
    has_api_divergence = any(
        record.get("outcome") == "api-divergence" for record in records)
    has_api_divergence = has_api_divergence or any(
        probe.get("api_divergent") for probe in probes)
    has_unresolved = any(
        record.get("outcome") == "unresolved" for record in records)
    return 1 if (has_unresolved or has_api_divergence) else 0


def outstanding_by_milestone(
    records: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    groups: dict[str, Counter[str]] = defaultdict(Counter)
    for record in records:
        outcome = record.get("outcome")
        if outcome == "matched":
            continue
        encoding = record.get("encoding")
        if outcome == "unresolved":
            milestone = "M0-audit-coverage"
        elif outcome in ("api-divergence", "unrepresentable"):
            milestone = "M1-descriptor-v2-interfaces"
        elif encoding in ("LEGACY", "3DNOW"):
            milestone = "M2-legacy-coverage"
        elif encoding in ("VEX", "XOP"):
            milestone = "M3-vex-xop"
        elif encoding in ("EVEX", "MVEX"):
            milestone = "M4-evex-amx"
        else:
            milestone = "M5-remaining-modes"
        groups[milestone][outcome] += 1
    return {
        milestone: {
            "total": sum(counts.values()),
            "outcomes": dict(sorted(counts.items())),
        }
        for milestone, counts in sorted(groups.items())
    }


def _make_probe_records(
    records: list[dict[str, Any]],
    profiles: list[dict[str, Any]],
    reference_tool: Path,
    harness_tool: Path,
) -> list[dict[str, Any]]:
    verified = [
        record for record in records
        if (record.get("reference") or {}).get("status") == "OK"
        and record.get("witness_bytes")
    ]
    candidates = candidate_probes_for_forms(verified)
    for profile in profiles:
        candidates.extend(boundary_candidates(profile_mode(profile), profile["id"]))
    if not candidates:
        return []
    reference_queries = [
        (candidate["probe_id"], candidate["mode"], candidate["bytes"])
        for candidate in candidates
    ]
    reference_results = run_reference_batch(reference_tool, reference_queries)
    selected = select_negative_probes(candidates, reference_results)
    if not selected:
        return []
    harness_queries = [
        (probe["probe_id"], probe["mode"], probe["bytes"]) for probe in selected
    ]
    harness_results = run_harness_batch(harness_tool, harness_queries)
    probe_records: list[dict[str, Any]] = []
    for probe in selected:
        actual = harness_results.get(probe["probe_id"])
        if actual is None:
            raise AuditError(f"missing harness result for probe {probe['probe_id']}")
        classification = classify_probe(
            probe["reference"], actual["c"], actual["cpp"])
        probe_records.append({
            "probe_id": probe["probe_id"],
            "kind": probe["kind"],
            "mode": probe["mode"],
            "mode_id": probe["mode_id"],
            "bytes_hex": probe["bytes"].hex(),
            "reference": probe["reference"],
            "c": actual["c"],
            "cpp": actual["cpp"],
            "outcome": classification["outcome"],
            "reference_status": classification["reference_status"],
            "api_divergent": classification["api_divergent"],
            "false_acceptance": classification["false_acceptance"],
        })
    return probe_records


def run_audit(args: argparse.Namespace) -> int:
    build_dir = Path(args.build_dir).resolve()
    output_dir = (args.output_dir or (build_dir / "zydis-audit")).resolve()
    audit_dir = build_dir / "zydis-audit"
    manifest_path = args.manifest or verify_reference.DEFAULT_MANIFEST
    try:
        source_dir = _resolve_source_dir(args, audit_dir)
        manifest = verify_reference.verify(source_dir, manifest_path)
    except (AuditError, verify_reference.ReferenceError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    helper_dir_text = audit_dir / "helper-dir.txt"
    helper_dir = (Path(helper_dir_text.read_text(encoding="utf-8").strip())
                  if helper_dir_text.is_file()
                  else audit_dir / "bin")
    try:
        harness_tool = _find_harness(build_dir, args.harness)
        reference_tool = _find_helper(helper_dir, "xendiza_zydis_reference")
        trace_tool = _find_helper(helper_dir, "xendiza_zydis_trace")
    except AuditError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    profiles = manifest["profiles"]
    tables = load_tables(source_dir)
    encoding_infos = parse_encoding_infos(source_dir)
    records: list[dict[str, Any]] = []
    exclusions: list[dict[str, Any]] = []
    for profile in profiles:
        profile_id = profile["id"]
        mode = profile_mode(profile)
        candidates, profile_exclusions = build_leaf_candidates(tables, profile)
        exclusions.extend(_annotate_exclusions(profile_exclusions, profile))
        print(
            f"[audit] {profile_id}: {len(candidates)} candidates, "
            f"{len(profile_exclusions)} excluded branches",
            file=sys.stderr)
        resolved, failures = _resolve_candidates(
            candidates, encoding_infos, trace_tool, profile_id)
        print(
            f"[audit] {profile_id}: {sum(len(items) for items in resolved.values())} "
            f"witnesses verified for {len(resolved)} candidates, "
            f"{len(candidates) - len(resolved)} unresolved candidates",
            file=sys.stderr)
        if resolved:
            queries: list[tuple[str, int, bytes]] = []
            query_owner: dict[str, tuple[int, bytes]] = {}
            for index in sorted(resolved):
                for variant_index, witness in enumerate(resolved[index]):
                    query_id = f"{profile_id}|{index}|{variant_index}"
                    queries.append((query_id, candidates[index].mode, witness))
                    query_owner[query_id] = (index, witness)
            reference_results = run_reference_batch(reference_tool, queries)
            harness_results = run_harness_batch(harness_tool, queries)
        else:
            queries = []
            query_owner = {}
            reference_results = {}
            harness_results = {}

        form_records: dict[str, dict[str, Any]] = {}
        resolved_base_keys: set[str] = set()
        for query_id, mode, witness in queries:
            index, _ = query_owner[query_id]
            candidate = candidates[index]
            reference = reference_results.get(query_id)
            actual = harness_results.get(query_id)
            if reference is None or actual is None:
                raise AuditError(f"missing helper result for {query_id}")
            base_key = candidate.base_key()
            resolved_base_keys.add(base_key)
            if reference.get("status") == "OK":
                operand_form = reference_operand_form(reference)
                form_key = f"{base_key};form={operand_form}"
                classification = classify_form(
                    reference, actual["c"], actual["cpp"])
            else:
                operand_form = "unresolved"
                form_key = f"{base_key};form=unresolved"
                classification = {
                    "outcome": "unresolved",
                    "reasons": [f"reference-status:{reference.get('status')}"],
                    "fields": [],
                }
            record = {
                "mode_id": profile_id,
                "mode": mode,
                "base_key": base_key,
                "form_key": form_key,
                "encoding": candidate.encoding,
                "map": candidate.map,
                "opcode_hex": "".join(f"{byte:02x}" for byte in candidate.opcodes),
                "definition_id": candidate.definition_id,
                "selectors": list(candidate.selectors),
                "operand_form": operand_form,
                "witness_hex": witness.hex(),
                "witness_bytes": witness,
                "reference": reference,
                "c": actual["c"],
                "cpp": actual["cpp"],
                "outcome": classification["outcome"],
                "reasons": classification["reasons"],
                "fields": classification["fields"],
            }
            existing = form_records.get(form_key)
            if existing is None:
                form_records[form_key] = record

        unresolved_by_base: dict[str, dict[str, Any]] = {}
        for index, candidate in enumerate(candidates):
            if index in resolved:
                continue
            base_key = candidate.base_key()
            if base_key in resolved_base_keys or base_key in unresolved_by_base:
                continue
            unresolved_by_base[base_key] = {
                "mode_id": profile_id,
                "mode": mode,
                "base_key": base_key,
                "form_key": f"{base_key};form=unresolved",
                "encoding": candidate.encoding,
                "map": candidate.map,
                "opcode_hex": "".join(f"{byte:02x}" for byte in candidate.opcodes),
                "definition_id": candidate.definition_id,
                "selectors": list(candidate.selectors),
                "operand_form": "unresolved",
                "witness_hex": "",
                "witness_bytes": b"",
                "reference": None,
                "c": None,
                "cpp": None,
                "outcome": "unresolved",
                "reasons": [failures.get(index, "no-witness-candidate")],
                "fields": [],
            }
        records.extend(form_records.values())
        records.extend(unresolved_by_base.values())

    exclusions.sort(key=lambda item: (
        item.get("mode_id", ""),
        item.get("reason", ""),
        json.dumps(item.get("path", []), sort_keys=True),
        item.get("filter", ""),
        int(item.get("index", -1)),
    ))

    try:
        probe_records = _make_probe_records(
            records, profiles, reference_tool, harness_tool)
    except AuditError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    integrity_errors = reconcile(records, probe_records, exclusions)
    if integrity_errors:
        for error in integrity_errors:
            print(f"error: {error}", file=sys.stderr)
        return 2

    zydis = manifest["reference"]["zydis"]
    zycore = manifest["reference"]["zycore"]
    provenance = {
        "zydis": {
            "version": zydis["version"],
            "revision": zydis["revision"],
            "repository": zydis["repository"],
            "source_url": zydis["source_url"],
            "license": zydis["license"],
        },
        "zycore": {
            "version": zycore["version"],
            "revision": zycore["revision"],
            "repository": zycore["repository"],
            "source_url": zycore["source_url"],
            "license": zycore["license"],
        },
        "xendiza": _git_provenance(),
        "normalization_version": NORMALIZATION_VERSION,
        "seed": int(args.seed if args.seed is not None else manifest.get("seed", 0)),
        "manifest": str(manifest_path),
    }
    coverage = write_reports(
        output_dir, records, probe_records, exclusions, provenance, profiles,
        mode_order=[profile["id"] for profile in profiles])

    if args.write_baseline is not None:
        summary = coverage["summary"]
        baseline = {
            "schema": 1,
            "zydis": {
                "version": zydis["version"],
                "revision": zydis["revision"],
            },
            "zycore": {
                "version": zycore["version"],
                "revision": zycore["revision"],
            },
            "profiles": [profile["id"] for profile in profiles],
            "normalization_version": provenance["normalization_version"],
            "seed": provenance["seed"],
            "xendiza": provenance["xendiza"],
            "candidate_count": summary["candidate_count"],
            "outcomes": summary["outcomes"],
            "by_mode": {
                mode_id: {
                    "candidate_count": info["candidate_count"],
                    "outcomes": info["outcomes"],
                }
                for mode_id, info in summary["by_mode"].items()
            },
            "excluded_branches": summary["excluded_branches"],
            "excluded_by_reason": summary["excluded_by_reason"],
            "unresolved_count": len(summary["unresolved"]),
            "outstanding_by_milestone": outstanding_by_milestone(records),
            "negative_probes": {
                "total": summary["negative_probes"]["total"],
                "by_kind": summary["negative_probes"]["by_kind"],
                "outcomes": summary["negative_probes"]["outcomes"],
                "reference_status": summary["negative_probes"]["reference_status"],
                "false_acceptance_count":
                    summary["negative_probes"]["false_acceptance_count"],
            },
        }
        baseline_path = Path(args.write_baseline).resolve()
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        with baseline_path.open("w", encoding="utf-8", newline="\n") as file:
            json.dump(baseline, file, indent=2, sort_keys=True)
            file.write("\n")

    if args.compare_baseline is not None:
        previous = _baseline_view(json.loads(
            args.compare_baseline.read_text(encoding="utf-8")
        ))
        current = _baseline_view(coverage["summary"])
        differences = _baseline_differences(previous, current)
        comparison = {
            "schema": 1,
            "baseline": str(args.compare_baseline),
            "previous": previous,
            "current": current,
            "changed": bool(differences),
            "differences": differences,
        }
        comparison_path = output_dir / "baseline_comparison.json"
        comparison_path.write_text(
            json.dumps(comparison, indent=2, sort_keys=True) + "\n",
            encoding="utf-8", newline="\n",
        )
        print(
            f"[audit] baseline comparison: "
            f"{'changed' if differences else 'identical'} "
            f"({len(differences)} field differences); see {comparison_path}",
            file=sys.stderr,
        )

    summary = coverage["summary"]
    outcomes = summary["outcomes"]
    print(
        f"[audit] wrote reports to {output_dir}: "
        f"{summary['candidate_count']} candidates, "
        f"{outcomes.get('matched', 0)} matched, "
        f"{outcomes.get('mismatch', 0)} mismatch, "
        f"{outcomes.get('missing', 0)} missing, "
        f"{outcomes.get('unrepresentable', 0)} unrepresentable, "
        f"{outcomes.get('api-divergence', 0)} API-divergent, "
        f"{outcomes.get('unresolved', 0)} unresolved",
        file=sys.stderr)
    return audit_exit_code(records, probe_records)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", required=True, type=Path)
    parser.add_argument("--source-dir", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--harness", type=Path)
    parser.add_argument("--seed", type=int)
    parser.add_argument("--write-baseline", type=Path)
    parser.add_argument("--compare-baseline", type=Path)
    args = parser.parse_args(argv)
    try:
        return run_audit(args)
    except AuditError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
