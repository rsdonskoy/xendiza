"""Independent verifier for the tiered Zydis descriptor snapshot.

This is deliberately a consumer of the pinned raw export, generator inputs,
and generated snapshot.  Expected runtime words come from the export
definition and the independent reference decoder, never from the generated
rules. Staging uses an isolated mode-and-bytes probe. Production checks
also replay the same inputs through all public entry points.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import csv
from dataclasses import dataclass
import hashlib
import json
import re
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
DIFF = Path(__file__).resolve().parent
sys.path.insert(0, str(DIFF))
sys.path.insert(0, str(DIFF / "zydis_audit"))

import generate_zydis_descriptors as gen  # noqa: E402
from audit_zydis import (check_public_word, run_harness_batch,
                         run_reference_batch, run_trace_batch)  # noqa: E402
from zydis_audit.classify import expected_error_for_status
from zydis_audit import forms, normalize, probes, tables  # noqa: E402

POLICY_SHA = "cee3f030f466a1f7af0a2f9fdca9300379b5b56ebfad936bca6be1606cbc0dbe"
EXPECTED_COUNTS = {
    "legacy-32 full": (821, 8185),
    "long-64 full": (973, 8998),
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fail(message: str):
    raise VerificationError(message)


class VerificationError(RuntimeError):
    pass


def require(condition: bool, message: str):
    if not condition:
        fail(message)


def check(value, expected, label: str):
    require(value == expected, f"{label}: {value!r} != expected {expected!r}")


def check_resolved_result(actual: dict, *, expected_word: int,
                          expected_length: int, selected_key: str,
                          expected_key: str, full: bool, label: str) -> None:
    require(actual["resolved"], f"{label}: probe did not resolve")
    # A resolver that accepts a form through more than one rule cannot prove
    # which selector path produced the result, so ambiguity is a failure.
    check(actual["match_count"], 1, f"{label} unique matching rule")
    check(actual["word"], expected_word, f"{label} result word")
    check(actual["length"], expected_length, f"{label} length")
    check(selected_key, expected_key, f"{label} selected export key")
    if not full:
        check(actual["word"] >> 16, 0, f"{label} ISA-only metadata suppression")


def verify_fault_detection() -> None:
    """Prove each requested comparison fault is rejected by the guard."""
    expected_word = (3 | (7 << 8) | (5 << 16) | (2 << 62)
                     | (1 << 32) | (2 << 42) | (3 << 52))
    actual = {
        "resolved": True, "match_count": 1, "word": expected_word,
        "length": 3,
    }

    def accepts(candidate: dict, selected_key: str, full: bool) -> bool:
        try:
            check_resolved_result(
                candidate, expected_word=expected_word, expected_length=3,
                selected_key=selected_key, expected_key="selected", full=full,
                label="fault fixture",
            )
        except VerificationError:
            return False
        return True

    require(accepts(actual, "selected", True), "unmodified result must pass")
    mutations = [
        # A dropped selector changes the exported selector path.
        ("dropped selector", actual, "selected;MODRM_REG=7", True),
        # Conflicting matches leave the selected path ambiguous.
        ("conflicting match", {**actual, "match_count": 2}, "selected", True),
        # Length is checked both independently and in the packed word.
        ("wrong reported length", {**actual, "length": 4}, "selected", True),
        ("wrong packed length", {**actual, "word": expected_word ^ 3}, "selected", True),
        # ISA bits are checked in the full and ISA-only tiers.
        ("full ISA id", {**actual, "word": expected_word ^ (1 << 8)}, "selected", True),
        ("ISA-only ISA id", {
            **actual, "word": (3 | (7 << 8)), "length": 3,
        }, "selected", False),
        # Dropping or inventing full tier/count bits is rejected.
        ("full reported as ISA-only",
         {**actual, "word": expected_word & ((1 << 62) - 1)}, "selected", True),
        ("ISA-only reported as full",
         {**actual, "word": (3 | (7 << 8) | (1 << 62))}, "selected", False),
        # Swap the first two 10-bit full operand slots.
        ("swapped full operands", {
            **actual,
            "word": (expected_word & ~((1023 << 32) | (1023 << 42)))
                    | (((expected_word >> 42) & 1023) << 32)
                    | (((expected_word >> 32) & 1023) << 42),
        }, "selected", True),
    ]
    for name, candidate, selected_key, full in mutations:
        require(not accepts(candidate, selected_key, full),
                f"fault guard accepted {name}")


@dataclass(frozen=True)
class Probe:
    executable: Path
    harness: Path | None


def verify_register_variation(rows: list[dict[str, str]],
                              references: dict[str, dict],
                              actuals: dict[str, dict],
                              probe_path: Probe, reference_path: Path,
                              raw_policy: list[str],
                              per_mode: int = 128) -> tuple[int, int]:
    """Resolve varied register indices from bytes, never from a witness key."""
    policy_rows = {name.lower() for name in raw_policy}
    queries = []
    baselines = {}
    rows_per_mode = {32: 0, 64: 0}
    for index, row in enumerate(rows):
        mode = int(row["mode"])
        if rows_per_mode[mode] >= per_mode:
            continue
        if "mod:reg" not in row["base_key"] or row["encoding"] == "3DNOW":
            continue
        reference = references.get(str(index))
        actual = actuals.get(f"p-{index}")
        if reference is None or actual is None or not actual["resolved"]:
            continue
        if reference["modrm_offset"] <= 0 or reference["modrm_offset"] >= len(
                bytes.fromhex(row["witness_hex"])):
            continue
        is_full = (row["encoding"] == "LEGACY"
                   and row["reference_mnemonic"].lower() in policy_rows)
        if is_full:
            continue
        rows_per_mode[mode] += 1
        record = {
            "form_key": row["form_key"], "mode": mode,
            "witness_bytes": bytes.fromhex(row["witness_hex"]),
            "reference": reference,
        }
        for candidate in probes.reserved_selector_candidates(record):
            query_id = f"register-{index}-{candidate['selector_reg']}"
            queries.append((query_id, mode, candidate["bytes"]))
            baselines[query_id] = (index, candidate)
    variants_reference = run_reference_batch(reference_path, queries)
    variants_probe = run_probe(
        probe_path, [(query_id, mode, data)
                     for query_id, mode, data in queries])
    accepted = 0
    distinct_rows = set()
    for query_id, mode, data in queries:
        index, candidate = baselines[query_id]
        row = rows[index]
        base_reference = references[str(index)]
        variant_reference = variants_reference.get(query_id)
        variant_actual = variants_probe.get(query_id)
        if variant_reference is None or variant_actual is None:
            continue
        if variant_reference["status"] != "OK":
            continue
        variant_tokens = [normalize.normalize_reference_operand(item)
                          for item in variant_reference["operands"]]
        base_tokens = [normalize.normalize_reference_operand(item)
                       for item in base_reference["operands"]]
        if (variant_reference["length"] != base_reference["length"]
                or variant_reference["mnemonic"] != base_reference["mnemonic"]
                or variant_reference["isa_set"] != base_reference["isa_set"]
                or variant_tokens != base_tokens):
            continue
        label = (f"{row['mode']}:{row['form_key']}:register={candidate['selector_reg']}")
        try:
            require(variant_actual["resolved"], f"{label}: probe did not resolve")
            check(variant_actual["match_count"], 1, f"{label} unique matching rule")
            check(variant_actual["word"], actuals[f"p-{index}"]["word"],
                  f"{label} result word")
            check(variant_actual["length"], base_reference["length"],
                  f"{label} length")
        except VerificationError as exc:
            fail(str(exc))
        require(data != bytes.fromhex(row["witness_hex"]),
                f"{label}: generated bytes did not change")
        accepted += 1
        distinct_rows.add(index)
    require(accepted >= 32, f"varied register coverage only {accepted} forms")
    require(len(distinct_rows) >= 16,
            f"varied register coverage only {len(distinct_rows)} source forms")
    return accepted, len(distinct_rows)


def verify_rex_order(probe_path: Probe, reference_path: Path) -> int:
    # Each first byte is an ignored REX. Only the length may change.
    cases = ("48660500000000", "48668bc0", "416690", "416790",
             "4867b800000000", "4166488bc0", "48408bc0")
    queries = [(data, 64, bytes.fromhex(data))
               for case in cases for data in (case, case[2:])]
    refs = run_reference_batch(reference_path, queries)
    actuals = run_probe(probe_path, queries)
    for case in cases:
        short = case[2:]
        for data in (case, short):
            check(refs[data]["status"], "OK", data)
            check(actuals[data]["word"] & 255, refs[data]["length"], data)
        check(refs[case]["mnemonic"], refs[short]["mnemonic"], case)
        check(refs[case]["operands"], refs[short]["operands"], case)
        check(actuals[case]["word"], actuals[short]["word"] + 1, case)
    return len(cases)


def mvex_sss_masks(source: Path, rules) -> bytes:
    """Recover the v4.1.1 SSS validity bitmap for each exported MVEX definition."""
    decoder = (source / "Decoder.c").read_text(encoding="utf-8")
    definitions = (source / "Generated/InstructionDefinitions.inc").read_text(encoding="utf-8")
    table = decoder.partition("// Check for invalid MVEX.SSS values")[2].partition("};")[0]
    masks = {}
    for name, row in re.findall(r"// (ZYDIS_MVEX_FUNC_\w+)\s*\{([01, ]+)\}", table):
        bits = [int(x) for x in row.split(",")]
        require(len(bits) == 8 and name not in masks, f"invalid SSS row {name}")
        masks[name] = sum(bit << i for i, bit in enumerate(bits))
    require(len(masks) == 26, "incomplete MVEX functionality table")
    section = definitions.partition("ISTR_DEFINITIONS_MVEX[]")[2].partition("};")[0]
    rows = re.findall(r"ZYDIS_MNEMONIC_(\w+).*?\b(ZYDIS_MVEX_FUNC_\w+)", section)
    check(len(rows), sum(f == "MVEX" for f, _ in rules.definitions), "MVEX definition count")
    result = bytearray()
    for index, (name, function) in enumerate(rows):
        check(name, rules.definitions["MVEX", index].mnemonic, f"MVEX definition {index}")
        require(function in masks, f"unknown SSS functionality {function}")
        result.append(masks[function])
    return bytes(result)


def verify_vector_prefix_variants(rows, probe_path: Probe, reference_path: Path,
                                  isa_ids: dict) -> tuple[int, int]:
    """Toggle vvvv, V', mask and zeroing bits independently of the rule model."""
    variants = set()
    sss_variants = set()
    for row in rows:
        if row["encoding"] not in ("EVEX", "MVEX", "VEX", "XOP"):
            continue
        data = bytearray.fromhex(row["witness_hex"])
        if row["encoding"] == "MVEX":
            witness = data[:int(row["reference_length"])]
            for sss in range(8):
                witness[3] = (witness[3] & 0x8F) | (sss << 4)
                sss_variants.add((int(row["mode"]), bytes(witness)))
        if data[0] not in (0x62, 0xC4, 0xC5, 0x8F):
            continue
        fields = [(1 if data[0] == 0xC5 else 2, (8, 64))]
        if data[0] == 0x62:
            fields.append((3, (8, 128, 1)))
        for offset, bits in fields:
            for bit in bits:
                data[offset] ^= bit
                variants.add((int(row["mode"]), bytes(data)))
                data[offset] ^= bit
    check(len(variants), 56381, "pinned vector prefix variant count")
    check(len(sss_variants), 3256, "pinned MVEX SSS variant count")
    rejected_sss = 0
    ordered = sorted(variants | sss_variants)
    for start in range(0, len(ordered), 4096):
        queries = [(str(i), mode, data)
                   for i, (mode, data) in enumerate(ordered[start:start + 4096])]
        refs = run_reference_batch(reference_path, queries)
        actuals = run_probe(probe_path, queries)
        for key, mode, data in queries:
            ref, actual = refs[key], actuals[key]
            label = f"vector prefix {mode}:{data.hex()} ({ref['status']})"
            valid = ref["status"] == "OK"
            check(actual["resolved"], valid, label)
            check(actual["length"], ref["length"], label)
            if valid:
                check(actual["word"], (isa_ids[ref["isa_set"]] << 8) | ref["length"], label)
            else:
                check(actual["word"], expected_error_for_status(ref["status"]) << 8, label)
                rejected_sss += (mode, data) in sss_variants
    check(rejected_sss, 812, "rejected MVEX SSS variants")
    return len(variants), len(sss_variants)


def verify_vector_sources(probe_path: Probe, reference_path: Path, isa_ids: dict) -> int:
    cases = {
        "zmm16-reg": "62f17c4058c0",
        "zmm16-mem": "62f17c405800",
        "zmm31-reg": "62f1044058c0",
        "vsib-high": "62f27d0190040c",
        "reserved-v2": "62f17c4028c0",
        "reserved-vvvv": "62f1744828c0",
        "reserved-vex": "c5f077",
    }
    queries = [(name, 64, bytes.fromhex(data)) for name, data in cases.items()]
    references = run_reference_batch(reference_path, queries)
    actuals = run_probe(probe_path, queries)
    for name in cases:
        reference = references[name]
        valid = not name.startswith("reserved-")
        check(reference["status"], "OK" if valid else "BAD_REGISTER", name)
        check(actuals[name]["resolved"], valid, name)
        expected = ((isa_ids[reference["isa_set"]] << 8) | reference["length"]
                    if valid else 0xE200)
        check(actuals[name]["word"], expected, name)
    return len(cases)


def verify_mask_legality(probe_path: Probe, reference_path: Path) -> int:
    """Cover allowed, required, forbidden, and zero-mask register/memory cases."""
    cases = [
        ("allowed-unmasked", bytes.fromhex("62f17c481100"), True),
        ("allowed-masked", bytes.fromhex("62f17c491100"), True),
        ("required-unmasked", bytes.fromhex("62f27d0890040c"), False),
        ("required-masked", bytes.fromhex("62f27d0990040c"), True),
        ("forbidden-unmasked", bytes.fromhex("62f27d08dec0"), True),
        ("forbidden-masked", bytes.fromhex("62f27d09dec0"), False),
        ("zero-mask-register", bytes.fromhex("62f17cc911c0"), True),
        ("zero-mask-memory", bytes.fromhex("62f17cc91100"), False),
    ]
    queries = [(name, 64, data) for name, data, _accepted in cases]
    references = run_reference_batch(reference_path, queries)
    actuals = run_probe(probe_path, queries)
    for name, _data, accepted in cases:
        reference = references.get(name)
        actual = actuals.get(name)
        require(reference is not None and actual is not None,
                f"mask fixture {name}: missing result")
        if accepted:
            check(reference["status"], "OK", f"mask fixture {name} reference status")
            require(actual["resolved"], f"mask fixture {name}: descriptor rejected valid form")
            check(actual["length"], reference["length"], f"mask fixture {name} length")
        else:
            check(reference["status"], "INVALID_MASK",
                  f"mask fixture {name} reference status")
            require(not actual["resolved"], f"mask fixture {name}: descriptor accepted invalid mask")
            check(actual["length"], 0, f"mask fixture {name} rejected length")
            check(actual["word"], 0xE200, f"mask fixture {name} rejected error word")
    return len(cases)


def export_base_key(path) -> str:
    raw = tuple((selector.node, selector.index) for selector in path.selectors)
    resolved = tables.resolve_path(raw)
    mode = 32 if path.profile == "legacy32" else 64
    selectors = forms.canonical_selectors(raw, mode, resolved)
    opcodes = "".join(f"{byte:02x}" for byte in resolved["opcodes"])
    return (
        f"mode={mode};enc={resolved['encoding']};map={resolved['map']};op={opcodes};"
        f"def={path.definition_index}" + "".join(f";{item}" for item in selectors)
    )


def require_path_coverage(paths, evidence, expected_path_total: int) -> None:
    """Require one evidence record for every exported (profile, path_id)."""
    expected = {(path.profile, path.path_id) for path in paths}
    actual = {(record["profile"], record["path_id"]) for record in evidence}
    require(len(evidence) == expected_path_total,
            f"path evidence covers {len(evidence)} paths, "
            f"expected {expected_path_total}")
    missing = sorted(expected - actual)
    extra = sorted(actual - expected)
    require(not missing and not extra,
            f"path evidence identity mismatch: missing={missing[:5]} "
            f"extra={extra[:5]}")


def build_path_evidence(paths, candidates, exclusions, rows,
                        expected_path_total: int):
    """Reconcile every exported path against independent selector evidence.

    A path is either an independently enumerated leaf (with the positive
    witness rows for its canonical form) or an independently explained
    infeasible leaf.  Base-key coverage alone is not sufficient: duplicate
    canonical forms still carry distinct exported path IDs.
    """
    candidate_index = {}
    for candidate in candidates:
        raw = tuple(candidate.path)
        index = (candidate.mode, raw)
        require(index not in candidate_index,
                f"duplicate independent candidate path {index}")
        candidate_index[index] = candidate

    rows_by_key = defaultdict(list)
    for row_index, row in enumerate(rows):
        rows_by_key[(int(row["mode"]), row["base_key"])].append(row_index)

    evidence = []
    export_map = {}
    consumed_candidates = set()
    seen_paths = set()
    excluded_paths = 0
    excluded_by_reason = defaultdict(int)
    for path in paths:
        identity = (path.profile, path.path_id)
        require(identity not in seen_paths, f"duplicate export path identity {identity}")
        seen_paths.add(identity)
        mode = 32 if path.profile == "legacy32" else 64
        raw = tuple((selector.node, selector.index) for selector in path.selectors)
        record = {
            "profile": path.profile,
            "path_id": path.path_id,
            "raw_selectors": [[node, index] for node, index in raw],
        }
        candidate = candidate_index.get((mode, raw))
        if candidate is not None:
            base_key = candidate.base_key()
            require(base_key == export_base_key(path),
                    f"path {path.profile}:{path.path_id} candidate base key differs")
            row_indexes = rows_by_key.get((mode, base_key), [])
            require(row_indexes,
                    f"path {path.profile}:{path.path_id} candidate has no positive form rows")
            consumed_candidates.add((mode, raw))
            export_map.setdefault((mode, base_key), []).append(path)
            record["evidence"] = {
                "kind": "independent_candidate",
                "independent_selectors": [[node, index]
                                          for node, index in candidate.path],
                "base_key": base_key,
                "definition_id": candidate.definition_id,
                "positive_rows": [
                    {"index": row_index, "form_key": rows[row_index]["form_key"]}
                    for row_index in row_indexes
                ],
            }
        else:
            matches = [
                item for item in exclusions
                if item["mode"] == mode and (
                    raw == tuple(item["path"])
                    or (len(raw) > len(item["path"])
                        and raw[:len(item["path"])] == tuple(item["path"]))
                )
            ]
            require(bool(matches),
                    f"path {path.profile}:{path.path_id} is neither a candidate "
                    "nor justified exclusion")
            longest = max(len(item["path"]) for item in matches)
            best = defaultdict(list)
            for item in matches:
                if len(item["path"]) != longest:
                    continue
                key = (
                    tuple(item["path"]),
                    item["reason"],
                    item.get("filter"),
                )
                best[key].append(item.get("index"))
            require(
                len(best) == 1,
                f"path {path.profile}:{path.path_id} has ambiguous exclusions: "
                + repr(sorted(best, key=repr)),
            )
            (matched_path, reason, filter_name), filter_indexes = next(iter(best.items()))
            filter_indices = sorted({
                index for index in filter_indexes if index is not None
            })
            excluded_paths += 1
            excluded_by_reason[reason] += 1
            record["evidence"] = {
                "kind": "excluded_selector",
                "reason": reason,
                "matched_prefix": [[node, index] for node, index in matched_path],
                "filter": filter_name,
                "filter_indices": filter_indices,
            }
        evidence.append(record)

    require_path_coverage(paths, evidence, expected_path_total)
    require(len(consumed_candidates) == len(candidate_index),
            f"{len(candidate_index) - len(consumed_candidates)} independent "
            "candidate paths have no exported path")
    require(set(export_map) == {
        (candidate.mode, candidate.base_key()) for candidate in candidates
    }, "export/candidate key sets")
    return (evidence, export_map, excluded_paths,
            dict(sorted(excluded_by_reason.items())))


def expected_operand_token(path, operand, operand_size_map: int) -> str:
    semantic = gen.effective_semantic_type(operand)
    bits = gen.operand_width(path, operand, operand_size_map)
    if semantic.startswith("GPR") or semantic in ("XMM", "YMM", "ZMM", "MMX"):
        return f"reg:{bits}"
    if semantic == "FPR":
        return "x87:any"
    if semantic == "SREG":
        return "sreg:any"
    if semantic == "CR":
        return "creg:any"
    if semantic == "DR":
        return "dreg:any"
    if semantic in ("MEM", "MOFFS", "AGEN", "MIB"):
        token = f"mem:{bits}"
        if operand.encoding == "VSIB":
            token += ":vsib"
        return token
    if semantic == "PTR":
        return f"ptr:{bits}"
    if semantic == "REL":
        return f"rel:{bits}"
    if semantic.startswith("IMM"):
        return f"imm:{bits}"
    fail(f"unsupported full operand semantic type {semantic!r}")


def parse_probe_line(line: str) -> dict:
    parts = line.split()
    require(len(parts) == 6, f"malformed probe output: {line!r}")
    return {
        "word": int(parts[0]),
        "path_ordinal": int(parts[1]),
        "match_count": int(parts[2]),
        "fallback_pass": int(parts[3]),
        "length": int(parts[4]),
        "resolved": bool(int(parts[5])),
    }


def run_probe(probe: Probe, queries: list[tuple[str, int, bytes]]) -> dict[str, dict]:
    lines = []
    for query_id, mode, data in queries:
        lines.append(f"{mode}\t{data.hex() if data else '-'}")
    process = subprocess.run(
        [str(probe.executable)], input="\n".join(lines) + "\n", capture_output=True,
        text=True, timeout=1800, encoding="utf-8",
    )
    require(process.returncode == 0,
            f"probe failed with exit code {process.returncode}: {process.stderr.strip()}")
    outputs = process.stdout.splitlines()
    require(len(outputs) == len(queries),
            f"probe returned {len(outputs)} lines for {len(queries)} queries")
    results = {query[0]: parse_probe_line(line) for query, line in zip(queries, outputs)}
    if probe.harness:
        for start in range(0, len(queries), 4096):
            batch = queries[start:start + 4096]
            public = run_harness_batch(probe.harness, batch)
            for key, mode, data in batch:
                check_public_word(public[key], results[key]["word"], f"{key} {mode}:{data.hex()}")
    return results


def run_all(args) -> dict:
    output_dir = args.output_dir
    manifest_path = args.manifest
    rules_path = args.rules
    # Rebuild in memory.  No writer path is reachable from this program.
    rules, constraints, policy, raw_policy, canonical, isa_registry, instructions = (
        gen.load_inputs(rules_path, output_dir / "descriptor_instruction_registry.json")
    )
    check(constraints["mvex_sss_masks_hex"],
          mvex_sss_masks(args.decoder_tables.parent.parent, rules).hex(),
          "MVEX SSS masks by definition")
    require(len(raw_policy) == 90, "policy must contain exactly 90 raw names")
    require(len(set(raw_policy)) == 90, "policy raw names are not unique")
    require(len(policy) == 90, "policy aliases collapsed distinct names")
    for name in ("ADDPS", "MOVAPS", "VMOVAPS", "VZEROUPPER"):
        require(name not in policy, f"measurement-control mnemonic must be ISA-only: {name}")
    require("SETZ" in policy and "SETSSBSY" not in policy,
            "policy must admit SETZ and exclude SETSSBSY")
    legacy_mnemonics = {
        canonical(rules.definition_for(path).mnemonic)
        for path in rules.paths if path.family == "LEGACY"
    }
    require(all(canonical(name) in legacy_mnemonics for name in raw_policy),
            "policy contains a mnemonic with no Legacy path")
    operand_doc = json.loads(
        (output_dir / "descriptor_operand_registry.json").read_text(encoding="utf-8")
    )
    model = gen.Model(
        rules, constraints, policy, raw_policy, canonical, isa_registry,
        instructions, operand_doc["assignments"],
    )
    files, _path_map, _audit_manifest = gen.build_outputs(
        model, manifest_path, rules_path, gen.sha(rules_path)
    )
    actual_names = {
        p.name for p in output_dir.iterdir()
        if p.is_file() and (p.name in gen.MANAGED_FILES or p.name.startswith("descriptor_"))
    }
    expected_names = set(files)
    check(actual_names, expected_names, "managed snapshot file set")
    for name, data in files.items():
        check(sha((output_dir / name).read_bytes()), sha(data), f"fresh hash for {name}")
    public_files = gen.public_header_outputs(model)
    public_verified = 0
    if args.include_dir is not None:
        for name, data in sorted(public_files.items()):
            target = args.include_dir / name
            require(target.is_file(), f"missing public declaration {name}")
            check(sha(target.read_bytes()), sha(data),
                  f"fresh hash for include/{name}")
            public_verified += 1
        stale = gen.public_managed_compare(args.include_dir, public_files)
        require(not stale, f"stale public declarations: {stale}")
    manifest = json.loads(files["descriptor_manifest.json"].decode("utf-8"))
    check(manifest["schema"], 1, "manifest schema")
    check(manifest["normalization_version"], 2, "normalization version")
    check(manifest["policy"]["sha256"], POLICY_SHA, "policy hash")
    check(manifest["rules"]["records"], {"definition": 7919, "operand": 7947, "path": 16901},
          "export record counts")
    check(manifest["policy"]["encoding"], "LEGACY", "policy encoding")
    check(manifest["reference"], {
        "zydis": gen.ZYDIS_REVISION, "zycore": gen.ZYCORE_REVISION,
        "zydis_license": "MIT OR Apache-2.0", "zycore_license": "MIT",
    }, "reference pins")
    check(len(rules.paths), 16901, "export path count")
    require(len({(p.profile, p.path_id) for p in rules.paths}) == len(rules.paths),
            "duplicate path IDs")
    mask_cases = verify_mask_legality(args.probe, args.reference)
    vector_cases = verify_vector_sources(args.probe, args.reference, model.isa_id)
    rex_cases = verify_rex_order(args.probe, args.reference)
    # Independent candidate/exclusion reconciliation, both directions.
    audit_manifest = json.loads((args.audit_manifest).read_text(encoding="utf-8")) \
        if args.audit_manifest else {}
    tree = tables.parse_decoder_tables(args.decoder_tables)
    profiles = audit_manifest.get("profiles", [
        {"id": "legacy-32"}, {"id": "long-64"},
    ])
    candidates = {}
    candidate_records = []
    exclusions = []
    for profile in profiles:
        mode = tables._profile_mode(profile)
        found, excluded = forms.build_leaf_candidates(tree, profile)
        for candidate in found:
            candidates[(mode, candidate.base_key())] = candidate
            candidate_records.append(candidate)
        exclusions.extend({"mode": mode, **item} for item in excluded)
    require(len(candidates) == 16216, "independent leaf candidate key count")
    inventory_path = args.inventory
    with inventory_path.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    require(len(rows) == 18977, "inventory row count")
    vector_variants, sss_variants = verify_vector_prefix_variants(
        rows, args.probe, args.reference, model.isa_id)
    inventory_keys = {(int(row["mode"]), row["base_key"]) for row in rows}
    require(len(inventory_keys) == 16216, "inventory base-key count")
    check(inventory_keys, set(candidates), "inventory/candidate base-key sets")

    (path_evidence, export_map, excluded_paths,
     excluded_by_reason) = build_path_evidence(
        rules.paths, candidate_records, exclusions, rows, 16901)
    check(set(export_map), set(candidates), "export/candidate key sets")
    require(excluded_paths == 641, f"unjustified/missing excluded path count {excluded_paths}")
    require(sum(len(items) for items in export_map.values()) == 16901 - 641,
            "mapped export path count")

    policy_rows = {name.lower() for name in raw_policy}
    full_counts = {"legacy-32": 0, "long-64": 0}
    isa_counts = {"legacy-32": 0, "long-64": 0}
    for row in rows:
        profile = "legacy-32" if int(row["mode"]) == 32 else "long-64"
        is_full = (row["encoding"] == "LEGACY"
                   and row["reference_mnemonic"].lower() in policy_rows)
        (full_counts if is_full else isa_counts)[profile] += 1
    check((full_counts["legacy-32"], isa_counts["legacy-32"]), (821, 8185),
          "legacy-32 tier counts")
    check((full_counts["long-64"], isa_counts["long-64"]), (973, 8998),
          "long-64 tier counts")

    # Run reference, trace, and independent resolver on every positive form.
    encoded = [
        (str(index), int(row["mode"]), bytes.fromhex(row["witness_hex"]))
        for index, row in enumerate(rows)
    ]
    references = run_reference_batch(args.reference, encoded)
    traces = run_trace_batch(args.trace, encoded)
    probe_queries = [(f"p-{index}", int(row["mode"]),
                      bytes.fromhex(row["witness_hex"])) for index, row in enumerate(rows)]
    actuals = run_probe(args.probe, probe_queries)
    verify_fault_detection()

    failures = []
    seen_bases = set()
    forms_by_word: dict[int, set[tuple[int, str]]] = {}
    for index, row in enumerate(rows):
        label = f"{row['mode']}:{row['form_key']}"
        reference = references.get(str(index))
        trace = traces.get(str(index))
        actual = actuals.get(f"p-{index}")
        if reference is None or trace is None or actual is None:
            failures.append(f"{label}: helper result missing")
            continue
        mode = int(row["mode"])
        key = (mode, row["base_key"])
        paths = export_map.get(key, [])
        if not paths:
            failures.append(f"{label}: base key has no export path")
            continue
        seen_bases.add(key)
        try:
            check(reference["status"], "OK", f"{label} reference status")
            check(reference["length"], int(row["reference_length"]), f"{label} reference length")
            check(reference["mnemonic"], row["reference_mnemonic"], f"{label} reference mnemonic")
            check(reference["isa_set"], row["reference_isa_set"], f"{label} reference ISA")
            check(",".join(reference["operands"]), row["reference_operands"],
                  f"{label} reference operands")
            path = paths[0]
            definition = rules.definition_for(path)
            check(reference["mnemonic"].upper(), definition.mnemonic.upper(),
                  f"{label} raw mnemonic")
            check(reference["isa_set"], definition.isa_set, f"{label} definition ISA")
            canonical_mnemonic = canonical(reference["mnemonic"].upper())
            check(canonical_mnemonic, canonical(definition.mnemonic.upper()),
                  f"{label} canonical mnemonic")
            require(0 <= actual["path_ordinal"] < len(model.rule_order),
                    f"{label}: invalid path ordinal")
            selected = model.rule_order[actual["path_ordinal"]]
            check(actual["path_ordinal"],
                  model.rule_ordinal[(selected.profile, selected.path_id)],
                  f"{label} stable ordinal")
            selected_key = export_base_key(selected)
            original_tokens = set(row["base_key"].split(";"))
            selected_key = ";".join(
                token for token in selected_key.split(";")
                if not ((token.startswith("osz:") or token.startswith("asz:"))
                        and token not in original_tokens)
            )
            fallback = any(q.node in ("MANDATORY_PREFIX", "VEX", "XOP") and q.index == 0
                           for q in selected.selectors)
            check(bool(actual["fallback_pass"]), fallback, f"{label} fallback trace")
            full = model.full(path)
            if full:
                visible = model.visible_operands(definition)
                check(reference["visible"], len(visible), f"{label} visible operand count")
                actual_tokens = [normalize.normalize_reference_operand(item)[0]
                                 for item in reference["operands"]]
                expected_tokens = [expected_operand_token(
                    selected, operand, definition.operand_size_map)
                                   for operand in visible]
                check(actual_tokens, expected_tokens, f"{label} ordered operand forms")
                require(all(mapped for _, mapped in
                            (normalize.normalize_reference_operand(item)
                             for item in reference["operands"])),
                        f"{label}: unresolved reference operand")
                expected = (reference["length"]
                            | (model.isa_id[reference["isa_set"]] << 8)
                            | (model.instruction_id[canonical_mnemonic] << 16)
                            | (len(visible) << 62)
                            | sum(model.operand_id[
                                      gen.operand_key(
                                          selected, operand,
                                          definition.operand_size_map)]
                                  << (32 + 10 * i)
                                  for i, operand in enumerate(visible)))
            else:
                expected = reference["length"] | (model.isa_id[reference["isa_set"]] << 8)
            check_resolved_result(
                actual, expected_word=expected, expected_length=reference["length"],
                selected_key=selected_key, expected_key=row["base_key"], full=full,
                label=label,
            )
            check(trace["status"], "OK", f"{label} raw trace status")
            check(trace["length"], reference["length"], f"{label} raw trace length")
            check(trace["encoding"], selected.family, f"{label} raw trace encoding")
            check(trace["definition_id"], selected.definition_index,
                  f"{label} raw trace definition")
            require(trace["fallback_count"] >= 0, f"{label}: negative trace fallback count")
            # The pinned trace reports a different fallback diagnostic (for
            # example it is zero for the legacy POP LES/LDS fallback path).
            # A positive trace count still proves that our path must carry
            # the fallback marker; zero does not prove the converse.
            if trace["fallback_count"]:
                check(fallback, True, f"{label} reference fallback trace")
            forms_by_word.setdefault(actual["word"], set()).add(
                (mode, row["form_key"]))
        except VerificationError as exc:
            failures.append(str(exc))
            if len(failures) >= 25:
                break
    require(not failures, "positive comparison failures:\n" + "\n".join(failures))
    require(len(seen_bases) == 16216, f"positive witness coverage {len(seen_bases)} != 16216")
    register_variants, register_rows = verify_register_variation(
        rows, references, actuals, args.probe, args.reference, raw_policy)
    shared_words = [
        forms for forms in forms_by_word.values() if len(forms) > 1
    ]
    require(shared_words,
            "inventory must retain distinct form evidence for shared words")

    # Recreate the selected M0 negative probes from witness bytes and replay them.
    negative_records = []
    for index, row in enumerate(rows):
        reference = references[str(index)]
        negative_records.append({
            "form_key": row["form_key"], "mode": int(row["mode"]),
            "witness_bytes": bytes.fromhex(row["witness_hex"]),
            "reference": {
                "modrm_offset": reference["modrm_offset"], "length": reference["length"],
                "status": reference["status"],
            },
        })
    candidate_probes = probes.candidate_probes_for_forms(negative_records)
    for profile in profiles:
        candidate_probes.extend(probes.boundary_candidates(
            tables._profile_mode(profile), profile["id"]))
    reference_queries = [
        (item["probe_id"], item["mode"], item["bytes"]) for item in candidate_probes
    ]
    negative_references = run_reference_batch(args.reference, reference_queries)
    selected = probes.select_negative_probes(candidate_probes, negative_references)
    baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
    require(len(selected) == baseline["negative_probes"]["total"],
            f"negative probe count {len(selected)} != {baseline['negative_probes']['total']}")
    kinds = {}
    statuses = {}
    for item in selected:
        kinds[item["kind"]] = kinds.get(item["kind"], 0) + 1
        status = item["reference"]["status"]
        statuses[status] = statuses.get(status, 0) + 1
    check(kinds, baseline["negative_probes"]["by_kind"], "negative probe kinds")
    check(statuses, baseline["negative_probes"]["reference_status"],
          "negative probe reference statuses")
    negative_queries = [
        (item["probe_id"], item["mode"], item["bytes"]) for item in selected
    ]
    negative_actuals = run_probe(args.probe, negative_queries)
    false_successes = []
    for item in selected:
        actual = negative_actuals[item["probe_id"]]
        word = actual["word"]
        if actual["resolved"] or actual["length"] != 0:
            false_successes.append(
                f"{item['probe_id']} bytes={item['bytes'].hex()}: "
                f"accepted word=0x{word:x} resolved={actual['resolved']} "
                f"ordinal={actual['path_ordinal']}")
        elif actual["match_count"] != 0 or actual["fallback_pass"] != 0 or actual["path_ordinal"] != 0:
            false_successes.append(
                f"{item['probe_id']} bytes={item['bytes'].hex()}: "
                f"error leaked resolution trace "
                f"(matches={actual['match_count']} ordinal={actual['path_ordinal']} "
                f"fallback={actual['fallback_pass']} length={actual['length']})")
        elif word & ~0xFF00:
            false_successes.append(f"{item['probe_id']}: error word is not length-zero isolated: 0x{word:x}")
    require(not false_successes, "negative probe failures:\n" + "\n".join(false_successes[:25]))

    path_evidence_path = None
    if args.report:
        path_evidence_path = args.report.with_name(
            args.report.stem + "-path-evidence.json")
        path_evidence_path.write_text(json.dumps({
            "schema": 1,
            "total_paths": len(path_evidence),
            "candidate_paths": len(path_evidence) - excluded_paths,
            "excluded_paths": excluded_paths,
            "excluded_by_reason": excluded_by_reason,
            "paths": path_evidence,
        }, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")

    result = {
        "ok": True,
        "positive_rows": len(rows),
        "base_keys": len(seen_bases),
        "shared_result_word_groups": len(shared_words),
        "shared_result_word_forms": sum(len(group) for group in shared_words),
        "varied_register_forms": register_variants,
        "mask_legality_cases": mask_cases,
        "vector_source_cases": vector_cases,
        "vector_prefix_variants": vector_variants,
        "mvex_sss_variants": sss_variants,
        "public_replay": args.probe.harness is not None,
        "rex_order_cases": rex_cases,
        "varied_register_source_rows": register_rows,
        "full": full_counts,
        "isa_only": isa_counts,
        "candidate_paths": len(path_evidence) - excluded_paths,
        "excluded_paths": excluded_paths,
        "excluded_by_reason": excluded_by_reason,
        "path_evidence_records": len(path_evidence),
        "path_evidence_file": str(path_evidence_path) if path_evidence_path else None,
        "negative_probes": len(selected),
        "negative_by_kind": kinds,
        "false_successes": 0,
        "snapshot_files_verified": len(files) + 1 + public_verified,
    }
    if args.report:
        args.report.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                               encoding="utf-8", newline="\n")
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rules", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, default=gen.DEFAULT_OUTPUT)
    parser.add_argument("--manifest", type=Path, default=gen.DEFAULT_MANIFEST)
    parser.add_argument("--include-dir", type=Path, default=gen.DEFAULT_INCLUDE)
    parser.add_argument("--audit-manifest", type=Path,
                        default=ROOT / "test/data/zydis_audit_manifest.json")
    parser.add_argument("--decoder-tables", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--baseline", type=Path,
                        default=ROOT / "test/data/zydis_audit_baseline.json")
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--trace", type=Path, required=True)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--harness", type=Path)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args(argv)
    args.probe = Probe(args.probe, args.harness)
    try:
        result = run_all(args)
    except (VerificationError, gen.GenerationError, tables.AuditError) as error:
        print(f"verification failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
