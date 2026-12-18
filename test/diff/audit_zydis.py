#!/usr/bin/env python3
"""Run the pinned Zydis decode-coverage audit."""

from __future__ import annotations

import argparse
import hashlib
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
    normalize_mnemonic,
    normalize_reference_operand,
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
    """Select stable input and outcome fields for production comparison."""
    view = {
        "input_sha256": summary.get("input_sha256"),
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
                "false_acceptance_count", "error_mismatch_count", "leaked_success_fields_count",
            )
        },
    }
    if "by_tier" in summary:
        view["by_tier"] = summary["by_tier"]
    if "expected_tiers" in summary:
        view["expected_tiers"] = summary["expected_tiers"]
    return view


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


_REGISTRY: dict[str, Any] | None = None


def _registries() -> dict[str, Any]:
    """Load only the reviewed generated registries used for independent names."""
    global _REGISTRY
    if _REGISTRY is None:
        base = ROOT / "src" / "generated" / "zydis"
        def read(name: str, namespace: str) -> tuple[dict[str, int], dict[int, str]]:
            data = json.loads((base / name).read_text(encoding="utf-8"))
            pairs = [(item["name"], int(item["id"])) for item in data["assignments"]]
            return dict(pairs), {value: key for key, value in pairs}

        instructions, instruction_names = read(
            "descriptor_instruction_registry.json", "instruction")
        operands, operand_names = read(
            "descriptor_operand_registry.json", "operand")
        isas, isa_names = read("descriptor_isa_registry.json", "isa")
        policy = json.loads(
            (ROOT / "test" / "data" / "zydis_descriptor_policy.json").read_text(
                encoding="utf-8"))
        _REGISTRY = {
            "instructions": instructions,
            "instruction_names": instruction_names,
            "operands": operands,
            "operand_names": operand_names,
            "isas": isas,
            "isa_names": isa_names,
            "policy": set(policy["mnemonics"]),
        }
    return _REGISTRY


def _operand_token(operand_id: int) -> str:
    """Project a generated operand id onto the normalized reference class."""
    name = _registries()["operand_names"].get(int(operand_id))
    if name is None:
        return f"invalid:{operand_id:#x}"
    parts = name.split(":")
    if len(parts) != 3:
        return f"unmapped:{name}"
    semantic, _encoding, width = parts
    if semantic.startswith("gpr"):
        return f"reg:{width}"
    if semantic in ("mem", "agen", "moffs"):
        return f"mem:{width}"
    if semantic == "cr":
        return "creg:any"
    if semantic == "dr":
        return "dreg:any"
    if semantic == "sreg":
        return "sreg:any"
    if semantic == "rel":
        return f"rel:{width}"
    if semantic == "imm":
        return f"imm:{width}"
    if semantic == "ptr":
        return f"ptr:{width}"
    return f"unmapped:{name}"


def _expected_form(candidate: LeafCandidate, reference: dict[str, Any]) -> dict[str, Any]:
    """Derive the expected public result from reference output and policy."""
    registries = _registries()
    raw_mnemonic = str(reference.get("mnemonic", "")).strip().upper()
    normalized_mnemonic, mapped = normalize_mnemonic(
        reference.get("mnemonic", ""), "reference")
    if not mapped or not normalized_mnemonic:
        raise AuditError(f"unmapped reference mnemonic {raw_mnemonic!r}")
    tier = ("full" if candidate.encoding.upper() == "LEGACY"
            and raw_mnemonic in registries["policy"] else "isa-only")
    isa_name = str(reference.get("isa_set", "")).strip().upper()
    if isa_name not in registries["isas"]:
        raise AuditError(f"unknown reference ISA set {isa_name!r}")
    expected: dict[str, Any] = {
        "length": int(reference.get("length", 0)),
        "isa": registries["isas"][isa_name],
        "tier": tier,
        "opcode": 0,
        "identity": None,
        "operands": [],
    }
    if tier == "full":
        if normalized_mnemonic not in registries["instructions"]:
            raise AuditError(
                f"no generated instruction id for mnemonic {normalized_mnemonic!r}")
        operands: list[str] = []
        for raw in reference.get("operands", []):
            token, operand_mapped = normalize_reference_operand(raw)
            if not operand_mapped or not token:
                raise AuditError(
                    f"unmapped reference operand {raw!r} for {raw_mnemonic}")
            operands.append(token)
        if len(operands) != int(reference.get("visible", 0)):
            raise AuditError(
                f"visible operand count differs for {raw_mnemonic}")
        if len(operands) > 3:
            raise AuditError(
                f"full-tier policy form has more than three operands: {raw_mnemonic}")
        expected["opcode"] = registries["instructions"][normalized_mnemonic]
        expected["operands"] = operands
    return expected


def _actual_result(parts: list[str], label: str) -> dict[str, Any]:
    if len(parts) != 15:
        raise AuditError(f"harness {label} record must have 15 fields")
    raw = int(parts[0], 16)
    valid = bool(int(parts[1]))
    length = int(parts[2])
    error = int(parts[3])
    isa = int(parts[4], 16)
    is_full = bool(int(parts[5]))
    is_isa_only = bool(int(parts[6]))
    opcode = int(parts[7], 16)
    identity = int(parts[8], 16)
    count = int(parts[9])
    probes = [int(value, 16) for value in parts[10:15]]
    if (raw & 0xFF) != length:
        raise AuditError(f"harness {label} length accessor differs from raw word")
    error_byte = (raw >> 8) & 0xFF
    if valid:
        if length < 1 or length > 15 or error != 0:
            raise AuditError(f"harness {label} success has inconsistent status fields")
        if isa < 1 or isa > 255 or isa != error_byte:
            raise AuditError(f"harness {label} success has inconsistent ISA")
    else:
        if length != 0 or isa != 0:
            raise AuditError(f"harness {label} failure has inconsistent status fields")
        if error != (error_byte or 0xE0):
            raise AuditError(f"harness {label} failure has inconsistent error code")
    raw_opcode = (raw >> 16) & 0xFFFF
    raw_count = (raw >> 62) & 3
    if valid:
        if is_full != (raw_opcode != 0) or is_isa_only != (raw_opcode == 0):
            raise AuditError(f"harness {label} tier accessors differ from raw word")
    else:
        if is_full or is_isa_only or raw_opcode != 0 or raw_count != 0:
            raise AuditError(f"harness {label} failure with nonzero payload")
    if opcode != raw_opcode:
        raise AuditError(f"harness {label} opcode accessor differs from raw word")
    if identity != (raw >> 16 if is_full else 0):
        raise AuditError(f"harness {label} identity accessor differs from raw word")
    if count != (raw_count if is_full else 0):
        raise AuditError(f"harness {label} operand count differs from raw word")
    if count > 3:
        raise AuditError(f"harness {label} has more than three operands")
    operands: list[int] = []
    for index in range(5):
        slot = (raw >> (32 + 10 * min(index, 2))) & 0x3FF if index < 3 else 0
        expected = slot if (is_full and index < count and slot != 0) else 0xFFFF
        if probes[index] != expected:
            raise AuditError(
                f"harness {label} operand accessor {index} differs from raw word")
        if index < count:
            operands.append(probes[index])
    if is_full:
        for index in range(count, 3):
            if ((raw >> (32 + 10 * index)) & 0x3FF) != 0:
                raise AuditError(f"harness {label} inactive operand slot is nonzero")
    return {
        "raw": raw,
        "valid": valid,
        "ok": valid,
        "length": length,
        "error": error,
        "isa": isa,
        "is_full": is_full,
        "is_isa_only": is_isa_only,
        "tier": "full" if is_full else "isa-only" if is_isa_only else "none",
        "opcode": opcode,
        "identity": identity,
        "operand_count": count,
        "operands": operands,
        "operand_probes": probes,
        "operand_tokens": [_operand_token(op) for op in operands],
    }


def run_harness_batch(
    executable: Path,
    queries: list[tuple[str, int, bytes]],
    timeout: int = 600,
) -> dict[str, dict[str, Any]]:
    lines = [f"{mode}\t{data.hex()}\t{qid}" for qid, mode, data in queries]
    pending = {qid for qid, _, _ in queries}
    if len(pending) != len(queries):
        raise AuditError("duplicate harness query ID")
    results: dict[str, dict[str, Any]] = {}
    for line in _run_helper(executable, lines, timeout, ("--single",)):
        parts = line.split("\t")
        if len(parts) != 47:
            raise AuditError(f"malformed harness output: {line!r}")
        if parts[0] not in pending or parts[46] not in ("0", "1"):
            raise AuditError(f"unexpected harness ID or agreement flag: {line!r}")
        pending.remove(parts[0])
        try:
            c_result = _actual_result(parts[1:16], "C")
            cpp_result = _actual_result(parts[16:31], "C++ uint8 span")
            cpp_bytes = _actual_result(parts[31:46], "C++ std::byte span")
        except ValueError as error:
            raise AuditError(f"malformed harness fields for {parts[0]}") from error
        harness_agree = parts[46] == "1"
        computed_agree = (api_results_agree(c_result, cpp_result)
                          and api_results_agree(c_result, cpp_bytes))
        if harness_agree != computed_agree:
            raise AuditError(
                f"harness API agreement column disagrees for {parts[0]}")
        results[parts[0]] = {
            "c": c_result,
            "cpp": cpp_result,
            "cpp_bytes": cpp_bytes,
            "api_agree": harness_agree,
        }
    if pending:
        raise AuditError(f"missing harness result for {min(pending)}")
    return results


def check_public_word(result: dict, expected: int, label: str) -> None:
    """Compare all 64 bits, including unused slots, on all three public APIs."""
    for api in ("c", "cpp", "cpp_bytes"):
        actual = result[api]["raw"]
        if actual != expected:
            raise AuditError(f"{label} {api}: got {actual:#018x}, expected {expected:#018x}")
    if not result["api_agree"]:
        raise AuditError(f"{label}: public accessors disagree")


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


def _registry_identity(path: Path, version: str) -> dict[str, str]:
    return {
        "version": version,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }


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
    return int(any(r.get("outcome") != "matched" for r in records)
               or any(p.get("outcome") != "rejected" or p.get("api_divergent")
                      for p in probes))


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
            probe["reference"], actual["c"], actual["cpp"],
            actual["cpp_bytes"])
        probe_records.append({
            "probe_id": probe["probe_id"],
            "kind": probe["kind"],
            "mode": probe["mode"],
            "mode_id": probe["mode_id"],
            "bytes_hex": probe["bytes"].hex(),
            "reference": probe["reference"],
            "c": actual["c"],
            "cpp": actual["cpp"],
            "cpp_bytes": actual["cpp_bytes"],
            "outcome": classification["outcome"],
            "reference_status": classification["reference_status"],
            "api_divergent": classification["api_divergent"],
            "false_acceptance": classification["false_acceptance"],
            "expected_error": classification.get("expected_error"),
            "error_mismatch": classification.get("error_mismatch", False),
            "leaked_success_fields":
                classification.get("leaked_success_fields", False),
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
                expected = _expected_form(candidate, reference)
                classification = classify_form(
                    reference, actual["c"], actual["cpp"],
                    expected=expected,
                    cpp_bytes_result=actual["cpp_bytes"])
            else:
                operand_form = "unresolved"
                form_key = f"{base_key};form=unresolved"
                expected = None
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
                "cpp_bytes": actual["cpp_bytes"],
                "expected": expected,
                "expected_tier": (
                    expected["tier"] if expected is not None else None),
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
                "cpp_bytes": None,
                "expected": None,
                "expected_tier": None,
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
        "policy": _registry_identity(
            ROOT / "src/generated/zydis/descriptor_policy.json",
            manifest.get("policy_version", "policy-schema-1")),
        "registries": {
            "instruction": _registry_identity(
                ROOT / "src/generated/zydis/descriptor_instruction_registry.json",
                "registry-schema-1"),
            "isa": _registry_identity(
                ROOT / "src/generated/zydis/descriptor_isa_registry.json",
                "registry-schema-1"),
            "operand": _registry_identity(
                ROOT / "src/generated/zydis/descriptor_operand_registry.json",
                "registry-schema-1"),
            "mapping": _registry_identity(
                ROOT / "test/data/zydis_descriptor_mapping.json",
                "mapping-schema-1"),
        },
    }
    coverage = write_reports(
        output_dir, records, probe_records, exclusions, provenance, profiles,
        mode_order=[profile["id"] for profile in profiles])

    return finish_audit(args, output_dir, coverage["summary"], records, probe_records,
                        provenance, profiles)


def finish_audit(args, output_dir, summary, records, probe_records, provenance, profiles) -> int:
    """Always report differences before permitting any production baseline write."""
    status = audit_exit_code(records, probe_records)
    compare = args.compare_baseline
    if compare is None and args.write_baseline and args.write_baseline.exists():
        compare = args.write_baseline
    if compare is not None:
        try:
            previous = _baseline_view(json.loads(compare.read_text(encoding="utf-8")))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise AuditError(f"cannot compare production baseline {compare}: {exc}") from exc
        current = _baseline_view(summary)
        differences = _baseline_differences(previous, current)
        comparison = {
            "schema": 1,
            "baseline": str(compare),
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
        if differences:
            status = 1

    if args.write_baseline is not None and not status:
        baseline = {
            "schema": 2,
            "api_token_format": 2,
            "historical_five_slot": False,
            **_baseline_view(summary),
            "zydis": {k: provenance["zydis"][k] for k in ("version", "revision")},
            "zycore": {k: provenance["zycore"][k] for k in ("version", "revision")},
            "profiles": [profile["id"] for profile in profiles],
            "normalization_version": provenance["normalization_version"],
            "seed": provenance["seed"],
            "xendiza": provenance["xendiza"],
            "policy": provenance["policy"],
            "registries": provenance["registries"],
            "unresolved_count": len(summary["unresolved"]),
            "outstanding_by_milestone": outstanding_by_milestone(records),
        }
        baseline_path = Path(args.write_baseline).resolve()
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        with baseline_path.open("w", encoding="utf-8", newline="\n") as file:
            json.dump(baseline, file, indent=2, sort_keys=True)
            file.write("\n")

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
    return status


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
