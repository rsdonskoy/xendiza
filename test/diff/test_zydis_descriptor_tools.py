#!/usr/bin/env python3
"""Focused tests for descriptor policy semantics and comparison helpers."""

from __future__ import annotations

import argparse
import copy
import dataclasses
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

DIFF = Path(__file__).resolve().parent
sys.path.insert(0, str(DIFF))
sys.path.insert(0, str(DIFF / "zydis_audit"))

import generate_zydis_descriptors as gen  # noqa: E402
import verify_zydis_descriptors as verify  # noqa: E402
from zydis_descriptor_data import Operand, RuleSet, parse_bytes  # noqa: E402
from zydis_audit import forms, tables  # noqa: E402


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def load_model(rules_path: Path, **overrides):
    inputs = gen.load_inputs(
        rules_path, gen.DEFAULT_OUTPUT / "descriptor_instruction_registry.json"
    )
    return inputs, gen.Model(*inputs, **overrides)


def test_policy_exactness(inputs, model) -> None:
    rules, constraints, policy, raw_policy, canonical = inputs[:5]
    require("CMOVNB" in raw_policy and "CMOVAE" not in raw_policy,
            "fixture must distinguish a raw mnemonic from its canonical alias")
    require(canonical("CMOVNB") == "CMOVAE" and "CMOVAE" in policy,
            "fixture alias must canonicalize into the normalized policy")
    require(len({canonical(name) for name in raw_policy}) == len(raw_policy),
            "policy aliases must not collapse two distinct raw entries")

    raw_paths = [
        path for path in model.paths
        if path.family == "LEGACY"
        and rules.definition_for(path).mnemonic == "CMOVNB"
    ]
    require(raw_paths and all(model.full(path) for path in raw_paths),
            "exact raw policy name must select its Legacy paths")

    # Rename one selected definition to the alias target.  The canonical
    # policy still owns that target, but raw membership must reject it.
    alias_path = raw_paths[0]
    key = (alias_path.family, alias_path.definition_index)
    old_definition = rules.definition_for(alias_path)
    new_definition = dataclasses.replace(old_definition, mnemonic="CMOVAE")
    alias_model = copy.copy(model)
    alias_model.rules = RuleSet(
        rules.header, {**rules.definitions, key: new_definition},
        rules.operands, rules.paths,
    )
    require(not alias_model.full(alias_path),
            "canonical alias must not stand in for an exact raw policy name")

    setz_paths = [
        path for path in model.paths
        if path.family == "LEGACY"
        and rules.definition_for(path).mnemonic == "SETZ"
    ]
    require(setz_paths and all(model.full(path) for path in setz_paths),
            "SETZ is a full-policy instruction")
    setssbsy_paths = [
        path for path in model.paths
        if rules.definition_for(path).mnemonic == "SETSSBSY"
    ]
    require(setssbsy_paths and not any(model.full(path) for path in setssbsy_paths),
            "SETSSBSY paths must remain ISA-only")


def test_policy_difference(model) -> None:
    policy = json.loads(gen.DEFAULT_POLICY.read_text(encoding="utf-8"))
    previous = dict(policy)
    names = [
        name for name in policy["mnemonics"] if name != "SETZ"
    ] + ["SETSSBSY"]
    previous["mnemonics"] = names
    with tempfile.TemporaryDirectory() as temporary:
        old_path = Path(temporary) / "previous.json"
        old_path.write_text(json.dumps(previous), encoding="utf-8")
        report = gen.policy_difference(old_path, model)
    require(report["schema"] == 1 and report["encoding"] == "LEGACY",
            "policy difference schema")
    require(report["previous_sha256"] is not None
            and report["current_sha256"] is not None,
            "policy difference hashes")
    require(report["added_mnemonics"] == ["SETZ"], "policy addition set")
    require(report["removed_mnemonics"] == ["SETSSBSY"], "policy removal set")
    require(report["changed_mnemonics"] == sorted(
        set(policy["mnemonics"]) & set(names)
    ), "changed policy names are entries present on both sides")
    forms = report["affected_forms"]
    require(forms and {item["mnemonic"] for item in forms} == {"SETZ", "SETSSBSY"},
            "policy difference must identify only affected mnemonics")
    require(all(
        item["previous_tier"] != item["current_tier"]
        for item in forms
    ), "affected forms must carry the tier transition")
    require(any(
        item["mnemonic"] == "SETZ" and item["previous_tier"] == "isa-only"
        and item["current_tier"] == "full" for item in forms
    ), "SETZ transition direction")
    require(any(
        item["mnemonic"] == "SETSSBSY" and item["previous_tier"] == "full"
        and item["current_tier"] == "isa-only" for item in forms
    ), "SETSSBSY transition direction")
    require(all(
        item["consumer"] == ["descriptor-tables", "resolver"]
        and item["path"] and item["decode_path"] and item["definition"]
        and item["selectors"]
        for item in forms
    ), "affected forms must name consumers, definitions, paths, and selectors")
    unchanged = gen.policy_difference(gen.DEFAULT_POLICY, model)
    require(not unchanged["added_mnemonics"]
            and not unchanged["removed_mnemonics"]
            and not unchanged["affected_forms"],
            "identical policy comparison must be empty")


def test_diagnostics(rules_path: Path) -> None:
    inputs = gen.load_inputs(
        rules_path, gen.DEFAULT_OUTPUT / "descriptor_instruction_registry.json"
    )
    rules, constraints, policy, raw_policy, canonical, isa, instructions = inputs
    chosen = None
    for path in rules.paths:
        definition = rules.definition_for(path)
        visible = [
            operand for operand in rules.operands_for(definition)
            if operand.visibility != "HIDDEN"
        ]
        if path.family == "LEGACY" and definition.mnemonic in raw_policy and len(visible) >= 3:
            chosen = (path, definition)
            break
    require(chosen is not None, "fixture must contain a three-operand full form")
    path, definition = chosen
    key = (definition.family, definition.index)
    template = rules.operands[next(iter(rules.operands))]
    new_reference = max(rules.operands) + 1
    extra_operands = {
        new_reference + offset: dataclasses.replace(
            template, index=new_reference + offset, visibility="VISIBLE",
        )
        for offset in range(4)
    }
    four = dataclasses.replace(
        definition,
        operand_reference=new_reference,
        operand_count=4,
    )
    new_rules = RuleSet(
        rules.header,
        {**rules.definitions, key: four},
        {**rules.operands, **extra_operands},
        rules.paths,
    )
    try:
        gen.Model(
            new_rules, constraints, policy, raw_policy, canonical,
            isa, instructions,
        )
    except gen.GenerationError as error:
        message = str(error)
        require("consumer=descriptor-tables consumer=resolver" in message,
                "diagnostic must name both consumers")
        require(f"profile={path.profile}" in message
                and f"path={path.path_id}" in message,
                "diagnostic must name profile and path")
        require(
            f"definition={definition.family}:{definition.index}" in message
            and f"mnemonic={definition.mnemonic}" in message,
            "diagnostic must name definition and mnemonic",
        )
        require("full recipe has 4 visible operands" in message,
                "diagnostic must report the observed width")
        require("operand_count" in message and "operand_ids" in message,
                "diagnostic must name affected fields")
    else:
        raise AssertionError("four-operand full recipe must be rejected")


def test_selector_comparison(model) -> None:
    chosen = None
    for path in model.rules.paths:
        raw = tuple((selector.node, selector.index) for selector in path.selectors)
        mode = 32 if path.profile == "legacy32" else 64
        resolved = tables.resolve_path(raw)
        baseline = forms.canonical_selectors(raw, mode, resolved)
        for position, item in enumerate(raw):
            dropped = raw[:position] + raw[position + 1:]
            if forms.canonical_selectors(dropped, mode, resolved) != baseline:
                chosen = (raw, mode, resolved, baseline, item)
                break
        if chosen:
            break
    require(chosen is not None, "fixture must contain a selector-sensitive path")
    raw, mode, resolved, baseline, duplicate = chosen
    redundant = raw + (duplicate,)
    require(forms.canonical_selectors(redundant, mode, resolved) == baseline,
            "redundant decoder selectors must normalize to the same form")
    position = raw.index(duplicate)
    dropped = raw[:position] + raw[position + 1:]
    require(forms.canonical_selectors(dropped, mode, resolved) != baseline,
            "dropping a selector must change the normalized comparison")


def test_path_evidence_coverage(model) -> None:
    first_by_key = {}
    pair = None
    for path in model.rules.paths:
        key = (path.profile, verify.export_base_key(path))
        if key in first_by_key:
            pair = [first_by_key[key], path]
            break
        first_by_key[key] = path
    require(pair is not None,
            "fixture must contain two exported paths sharing a base key")
    evidence = [
        {"profile": path.profile, "path_id": path.path_id}
        for path in pair
    ]
    verify.require_path_coverage(pair, evidence, 2)
    for paths, records in ((pair, evidence[:-1]), (pair[:-1], evidence[:-1])):
        try:
            verify.require_path_coverage(paths, records, 2)
        except verify.VerificationError:
            pass
        else:
            raise AssertionError(
                "coverage accepted a missing path under the same base key")


def test_path_exclusion_evidence() -> None:
    def exported(path_id: str, selectors):
        return SimpleNamespace(
            profile="legacy32",
            path_id=path_id,
            selectors=[
                SimpleNamespace(node=node, index=index)
                for node, index in selectors
            ],
        )

    path = exported("same-prefix", [(1, 0)])
    rows = [
        {"mode": 32, "path": [(1, 0)], "reason": "same", "filter": "EMVEX", "index": 0},
        {"mode": 32, "path": [(1, 0)], "reason": "same", "filter": "EMVEX", "index": 1},
    ]
    evidence, _, excluded, counts = verify.build_path_evidence(
        [path], [], rows, [], 1,
    )
    require(excluded == 1 and counts == {"same": 1},
            "two raw table indices for one exclusion class must stay one path")
    require(evidence[0]["evidence"]["filter_indices"] == [0, 1],
            "all filter row indices must be retained")

    # A shorter prefix with another reason must not make an exact longer
    # exclusion ambiguous; the longest matched selector prefix wins.
    longer = exported("longer", [(1, 0), (14, 1)])
    rows = [
        {"mode": 32, "path": [(1, 0)], "reason": "shorter",
         "filter": "EMVEX", "index": 3},
        {"mode": 32, "path": [(1, 0), (14, 1)], "reason": "longer",
         "filter": "MODRM", "index": 4},
    ]
    evidence, _, _, counts = verify.build_path_evidence(
        [longer], [], rows, [], 1,
    )
    require(counts == {"longer": 1}
            and evidence[0]["evidence"]["filter_indices"] == [4],
            "longest exact exclusion prefix must determine the evidence")

    divergent = [
        {"mode": 32, "path": [(1, 0)], "reason": "reason-a",
         "filter": "EMVEX", "index": 0},
        {"mode": 32, "path": [(1, 0)], "reason": "reason-b",
         "filter": "EMVEX", "index": 0},
    ]
    try:
        verify.build_path_evidence([path], [], divergent, [], 1)
    except verify.VerificationError as error:
        require("ambiguous exclusions" in str(error),
                "ambiguous exclusion diagnostic")
    else:
        raise AssertionError("different reasons at the same prefix must fail")


def test_validation_metadata(inputs) -> None:
    rules = inputs[0]
    definitions = list(rules.definitions.values())
    for masks in (None, "ff", "00" * 407):
        try:
            gen.mvex_masks(rules, {"mvex_sss_masks_hex": masks})
        except gen.GenerationError as error:
            require("MVEX SSS" in str(error), "missing SSS metadata diagnostic")
        else:
            raise AssertionError("generation accepted incomplete MVEX masks")

    def packed(predicate):
        definition = next(item for item in definitions if predicate(item))
        return gen.register_constraints(definition, rules.operands_for(definition))

    ndsndd = packed(lambda item: item.uses_ndsndd)
    require((ndsndd >> 13) & 1, "uses_ndsndd must license vvvv")
    vsib_prefetch = next(
        item for item in definitions
        if item.is_gather and item.uses_vsib and not item.uses_ndsndd
    )
    value = gen.register_constraints(
        vsib_prefetch, rules.operands_for(vsib_prefetch))
    require((value >> 9) & 1 and (value >> 14) & 1 and not ((value >> 13) & 1),
            "gather-prefetch metadata bits must come from schema-2 fields")
    required = packed(lambda item: item.mask_policy == "REQUIRED")
    forbidden = packed(lambda item: item.mask_policy == "FORBIDDEN")
    zero_allowed = packed(lambda item: item.accepts_zero_mask)
    require(((required >> 15) & 3) == 1
            and ((forbidden >> 15) & 3) == 2
            and ((zero_allowed >> 17) & 1),
            "mask policy and accepted zero mask must be packed independently")


def test_backup_and_publication_failures() -> None:
    def files(root: Path) -> dict[str, bytes]:
        return {
            item.name: item.read_bytes()
            for item in sorted(root.iterdir()) if item.is_file()
        }

    def setup(case: Path):
        output = case / "out"
        stage = case / "stage"
        backup = case / "backup"
        case.mkdir()
        output.mkdir()
        stage.mkdir()
        (output / "descriptor_a.json").write_bytes(b"old-a")
        (output / "descriptor_b.json").write_bytes(b"old-b")
        (output / "descriptor_old.json").write_bytes(b"old-obsolete")
        manifest = case / "descriptor_manifest.json"
        manifest.write_bytes(b"old manifest\n")
        staged = {
            "descriptor_a.json": b"new-a",
            "descriptor_b.json": b"new-b",
            "descriptor_new.json": b"new-file",
        }
        for name, content in staged.items():
            (stage / name).write_bytes(content)
        return output, stage, backup, manifest, staged

    def unchanged(case: Path, output: Path, manifest: Path, before: dict[str, bytes]):
        require(files(output) == before, "publication failure changed output files")
        require(manifest.read_bytes() == b"old manifest\n",
                "publication failure changed the manifest")

    original_copy = gen.shutil.copy2
    original_replace = gen.os.replace
    original_unlink = gen.Path.unlink
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)

        # Failure before and during backup: publication must never begin.
        for failure_at in (1, 2):
            case = root / f"copy-{failure_at}"
            output, stage, backup, manifest, staged = setup(case)
            before = files(output)
            calls = 0

            def fail_copy(source, destination, *args, **kwargs):
                nonlocal calls
                calls += 1
                if calls == failure_at:
                    raise OSError("injected backup copy failure")
                return original_copy(source, destination, *args, **kwargs)

            gen.shutil.copy2 = fail_copy
            try:
                try:
                    gen.publish_snapshot(
                        stage, output, manifest, staged,
                        {"new": True}, backup,
                    )
                except gen.GenerationError:
                    pass
                else:
                    raise AssertionError("backup failure was not reported")
            finally:
                gen.shutil.copy2 = original_copy
            unchanged(case, output, manifest, before)

        # A copy that succeeds but is truncated must be caught by backup
        # verification before any original file is replaced.
        case = root / "partial-copy"
        output, stage, backup, manifest, staged = setup(case)
        before = files(output)

        def partial_copy(source, destination, *args, **kwargs):
            result = original_copy(source, destination, *args, **kwargs)
            if Path(destination).name == "descriptor_b.json":
                Path(destination).write_bytes(b"partial")
            return result

        gen.shutil.copy2 = partial_copy
        try:
            try:
                gen.publish_snapshot(
                    stage, output, manifest, staged, {"new": True}, backup,
                )
            except gen.GenerationError:
                pass
            else:
                raise AssertionError("partial backup was not detected")
        finally:
            gen.shutil.copy2 = original_copy
        unchanged(case, output, manifest, before)

        # Replacement fails after two old files and one new file changed.
        case = root / "replace"
        output, stage, backup, manifest, staged = setup(case)
        before = files(output)
        calls = 0

        def fail_replace(source, destination):
            nonlocal calls
            calls += 1
            if calls == 3:
                raise OSError("injected replacement failure")
            return original_replace(source, destination)

        gen.os.replace = fail_replace
        try:
            try:
                gen.publish_snapshot(
                    stage, output, manifest, staged, {"new": True}, backup,
                )
            except OSError:
                pass
            else:
                raise AssertionError("replacement failure was not reported")
        finally:
            gen.os.replace = original_replace
        unchanged(case, output, manifest, before)

        # Removal fails after every replacement; both old files must be
        # restored and the newly added file must be removed.
        case = root / "unlink"
        output, stage, backup, manifest, staged = setup(case)
        before = files(output)

        def fail_unlink(path: Path):
            if path.name == "descriptor_old.json":
                raise OSError("injected obsolete removal failure")
            return original_unlink(path)

        gen.Path.unlink = fail_unlink
        try:
            try:
                gen.publish_snapshot(
                    stage, output, manifest, staged, {"new": True}, backup,
                )
            except OSError:
                pass
            else:
                raise AssertionError("removal failure was not reported")
        finally:
            gen.Path.unlink = original_unlink
        unchanged(case, output, manifest, before)


def test_rex_prefix_order() -> None:
    for encoded, expected in (
        ("4866050000", (0, 0)), ("416690", (0, 0)), ("416790", (0, 0)),
        ("48408bc0", (0, 0)), ("4166488bc0", (1, 0)), ("66498bc0", (1, 1)),
    ):
        decoded = parse_bytes(bytes.fromhex(encoded), 64)
        require((decoded.rex_w, decoded.rex_b) == expected, f"REX order: {encoded}")


def test_post_smoke_corruption(rules: Path, audit: Path) -> None:
    """A broken staged header must stop --write even after the smoke probe passed."""
    # Keep generated probes under the CTest build directory instead of %TEMP%.
    with tempfile.TemporaryDirectory(
        prefix="descriptor-publication-", dir=Path.cwd()
    ) as temp:
        root = Path(temp)
        inputs = root / "zydis-audit"
        inputs.mkdir()
        for name in ("source-dir.txt", "helper-dir.txt", "zydis_inventory.csv"):
            shutil.copy2(audit / name, inputs / name)
        output = root / "out"
        manifest = root / "manifest.json"
        shutil.copytree(gen.DEFAULT_OUTPUT, output)
        shutil.copy2(gen.DEFAULT_MANIFEST, manifest)

        def snapshot():
            return {p: p.read_bytes() for p in [manifest, *output.iterdir()]}

        before = snapshot()
        smoke = gen.compile_check
        run = subprocess.run
        diagnostics = []

        def corrupt_after_smoke(stage, build_dir):
            smoke(stage, build_dir)
            # Keep the header compilable so only independent verification catches it.
            with (stage / "descriptor_resolver.hpp").open("ab") as stream:
                stream.write(b"\n// unexpected staged modification\n")

        def capture_verifier(command, *args, **kwargs):
            if len(command) > 1 and Path(command[1]).name == "verify_zydis_descriptors.py":
                try:
                    return run(command, *args, stderr=subprocess.PIPE, **kwargs)
                except subprocess.CalledProcessError as error:
                    diagnostics.append(error.stderr)
                    raise
            return run(command, *args, **kwargs)

        with patch.object(gen, "compile_check", corrupt_after_smoke), \
                patch.object(subprocess, "run", capture_verifier), \
                patch.object(gen, "publish_snapshot", side_effect=AssertionError(
                    "publication started before verification passed")):
            code = gen.main([
                "--rules", str(rules), "--build-dir", str(root), "--write",
                "--output-dir", str(output), "--manifest", str(manifest),
            ])
        require(code == 2 and any(b"fresh hash for descriptor_resolver.hpp" in message
                                  for message in diagnostics),
                f"expected staged header mismatch, got {diagnostics!r}")
        require(snapshot() == before, "late verification failure changed the snapshot")


def test_staged_64bit_fault_blocks_publish(rules: Path) -> None:
    """A fault only on the 64-bit path must stop the write before publication."""
    require(gen.shutil.which("clang++") or gen.shutil.which("g++"),
            "compiler required for staged 64-bit fault test")
    original_compile = gen.compile_check
    # Keep generated probes under the CTest build directory instead of %TEMP%.
    with tempfile.TemporaryDirectory(
        prefix="descriptor-fault-test-", dir=Path.cwd()
    ) as temporary:
        root = Path(temporary)
        output = root / "out"
        manifest = root / "manifest.json"
        shutil.copytree(gen.DEFAULT_OUTPUT, output)
        shutil.copy2(gen.DEFAULT_MANIFEST, manifest)
        before = {
            item.name: item.read_bytes()
            for item in sorted(output.iterdir()) if item.is_file()
        }
        manifest_before = manifest.read_bytes()
        observed = []

        def inject_64bit_fault(stage: Path, build_dir: Path) -> None:
            resolver = stage / "descriptor_resolver.hpp"
            text = resolver.read_text(encoding="utf-8")
            marker = (
                "    if (mode != 32 && mode != 64) "
                "return error_word(ErrorCode::kUnsupportedProfile);\n"
            )
            require(text.count(marker) == 1,
                    "cannot locate staged resolver mode check")
            resolver.write_text(
                text.replace(
                    marker,
                    marker
                    + "    if (mode == 64) "
                    + "return error_word(ErrorCode::kUndefinedInstruction);\n",
                    1,
                ),
                encoding="utf-8",
            )
            try:
                original_compile(stage, build_dir)
            except gen.GenerationError as error:
                observed.append(str(error))
                raise

        gen.compile_check = inject_64bit_fault
        try:
            code = gen.main([
                "--rules", str(rules),
                "--build-dir", str(root / "build"),
                "--write",
                "--output-dir", str(output),
                "--manifest", str(manifest),
            ])
        finally:
            gen.compile_check = original_compile
        require(code == 2, "64-bit staged fault did not fail the write")
        require(observed and "staged C++ smoke test failed" in observed[0],
                "64-bit staged fault was not reported by the smoke probe")
        after = {
            item.name: item.read_bytes()
            for item in sorted(output.iterdir()) if item.is_file()
        }
        require(after == before,
                "64-bit staged fault changed the published snapshot")
        require(manifest.read_bytes() == manifest_before,
                "64-bit staged fault changed the manifest")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--rules", type=Path,
        default=gen.ROOT / "build-audit-ninja" / "zydis-rules-v2.jsonl",
    )
    parser.add_argument("--publication-test", type=Path, metavar="AUDIT_DIR")
    args = parser.parse_args()
    if args.publication_test:
        test_post_smoke_corruption(args.rules, args.publication_test)
        print("post-smoke corruption blocked before publication")
        return 0
    inputs, model = load_model(args.rules)
    test_policy_exactness(inputs, model)
    test_policy_difference(model)
    test_diagnostics(args.rules)
    test_selector_comparison(model)
    test_path_evidence_coverage(model)
    test_path_exclusion_evidence()
    test_validation_metadata(inputs)
    test_backup_and_publication_failures()
    test_rex_prefix_order()
    test_staged_64bit_fault_blocks_publish(args.rules)
    print("descriptor policy, diagnostics, and selector tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
