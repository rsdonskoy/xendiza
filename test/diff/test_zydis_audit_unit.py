#!/usr/bin/env python3
"""Unit tests for the pinned Zydis audit tooling (no Zydis build needed)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import audit_zydis
from audit_zydis import audit_exit_code
from zydis_audit import classify, forms, normalize, probes, report, tables, verify_reference, witness
from zydis_audit.forms import LeafCandidate, canonical_selectors, exclusion_reason
from zydis_audit.tables import AuditError, enumerate_leaves, resolve_path
from zydis_audit.witness import EncodingInfo, generate_witness_variants


PROFILE32 = {"id": "legacy-32", "machine_mode": "ZYDIS_MACHINE_MODE_LEGACY_32"}
PROFILE64 = {"id": "long-64", "machine_mode": "ZYDIS_MACHINE_MODE_LONG_64"}
INFO_MODRM = EncodingInfo(flags=1, has_modrm=True, force_reg_form=False)


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True, text=True, encoding="utf-8", check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr)
    return result.stdout.strip()


def _init_commit(repo: Path, files: dict[str, str]) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "audit@example.invalid")
    _git(repo, "config", "user.name", "Audit Test")
    _git(repo, "config", "commit.gpgsign", "false")
    for relative, content in files.items():
        path = repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")
    return _git(repo, "rev-parse", "HEAD")


def _reference_tree(root: Path) -> tuple[Path, dict]:
    source = root / "zydis"
    files = {
        ".gitignore": "dependencies/\n",
        "src/Generated/DecoderTables.inc": "decoder tables fixture\n",
        "src/Generated/InstructionDefinitions.inc": "definitions fixture\n",
        "src/Generated/InstructionEncodings.inc": "encodings fixture\n",
    }
    zydis_rev = _init_commit(source, files)
    zycore = source / "dependencies" / "zycore"
    zycore_rev = _init_commit(zycore, {"LICENSE": "license fixture\n"})
    manifest = {
        "schema": 1,
        "reference": {
            "zydis": {
                "version": "v-test", "tag": "v-test", "revision": zydis_rev,
                "repository": "https://example.invalid/zydis",
                "source_url": "https://example.invalid/zydis/tree/v-test",
                "license": "MIT",
            },
            "zycore": {
                "version": "v-test", "tag": "v-test", "revision": zycore_rev,
                "repository": "https://example.invalid/zycore",
                "source_url": "https://example.invalid/zycore/tree/v-test",
                "license": "MIT",
            },
        },
    }
    for key, relative in (
        ("decoder_tables", "src/Generated/DecoderTables.inc"),
        ("instruction_definitions", "src/Generated/InstructionDefinitions.inc"),
        ("instruction_encodings", "src/Generated/InstructionEncodings.inc"),
    ):
        manifest[key] = {
            "path": relative,
            "sha256": hashlib.sha256((source / relative).read_bytes()).hexdigest(),
        }
    return source, manifest


def _write_manifest(path: Path, manifest: dict) -> Path:
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


class VerifyReferenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.source, self.manifest = _reference_tree(self.root)
        self.manifest_path = _write_manifest(self.root / "manifest.json", self.manifest)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_valid_reference(self) -> None:
        returned = verify_reference.verify(self.source, self.manifest_path)
        self.assertEqual(returned["reference"]["zydis"]["revision"],
                         self.manifest["reference"]["zydis"]["revision"])

    def test_missing_source_directory(self) -> None:
        with self.assertRaises(verify_reference.ReferenceError) as context:
            verify_reference.verify(self.root / "missing", self.manifest_path)
        self.assertIn("not found", str(context.exception))

    def test_not_a_git_checkout(self) -> None:
        source = self.root / "plain"
        (source / "src" / "Generated").mkdir(parents=True)
        for relative in (
            "src/Generated/DecoderTables.inc",
            "src/Generated/InstructionDefinitions.inc",
            "src/Generated/InstructionEncodings.inc",
        ):
            (source / relative).write_text("x", encoding="utf-8")
        (source / "dependencies" / "zycore").mkdir(parents=True)
        with self.assertRaises(verify_reference.ReferenceError) as context:
            verify_reference.verify(source, self.manifest_path)
        self.assertIn("not a Git checkout", str(context.exception))

    def test_dirty_source_tree(self) -> None:
        (self.source / "src" / "Generated" / "DecoderTables.inc").write_text(
            "changed\n", encoding="utf-8")
        with self.assertRaises(verify_reference.ReferenceError) as context:
            verify_reference.verify(self.source, self.manifest_path)
        self.assertIn("dirty", str(context.exception))

    def test_revision_mismatch(self) -> None:
        manifest = json.loads(json.dumps(self.manifest))
        manifest["reference"]["zydis"]["revision"] = "f" * 40
        path = _write_manifest(self.root / "bad-manifest.json", manifest)
        with self.assertRaises(verify_reference.ReferenceError) as context:
            verify_reference.verify(self.source, path)
        message = str(context.exception)
        self.assertIn("revision mismatch", message)
        self.assertIn("f" * 40, message)
        self.assertIn(self.manifest["reference"]["zydis"]["revision"], message)


class TableAdapterTests(unittest.TestCase):
    def _opcode_tables(self, child: tuple, mode_row: list[tuple]) -> dict:
        row = [("invalid",)] * 256
        row[0] = child
        return {
            "FILTERS_OPCODE": [row],
            "FILTERS_MODE": [mode_row],
        }

    def test_unknown_filter_identifies_filter_and_path(self) -> None:
        tables = {"FILTERS_OPCODE": [[("filter", "FUTURE_FILTER", 0)]]}
        with self.assertRaises(AuditError) as context:
            enumerate_leaves(tables, PROFILE32)
        message = str(context.exception)
        self.assertIn("FUTURE_FILTER", message)
        self.assertIn("OPCODE", message)

    def test_fallback_requires_proof_for_every_primary_selector(self) -> None:
        primary = ("def", 0, 2)
        modrm = [primary] * 8
        mandatory = [("def", 0, 1), primary, primary,
                     ("filter", "MODRM_REG", 0), primary]
        tables = {
            "FILTERS_OPCODE": [[("filter", "MANDATORY_PREFIX", 0)]],
            "FILTERS_MANDATORY_PREFIX": [mandatory],
            "FILTERS_MODRM_REG": [modrm],
        }
        leaves, exclusions = enumerate_leaves(tables, PROFILE32)
        self.assertNotIn(1, [leaf["definition_id"] for leaf in leaves])
        self.assertEqual(exclusions[0]["reason"], "mandatory-prefix-fallback-unreachable")
        modrm[-1] = ("invalid",)
        leaves, exclusions = enumerate_leaves(tables, PROFILE32)
        self.assertIn(1, [leaf["definition_id"] for leaf in leaves])
        self.assertFalse(exclusions)

    def test_mode_branch_filtering_tracks_exclusions(self) -> None:
        mode_row = [("def", 0, 1), ("def", 0, 2), ("def", 0, 3)]
        tables = self._opcode_tables(("filter", "MODE", 0), mode_row)
        leaves32, exclusions32 = enumerate_leaves(tables, PROFILE32)
        leaves64, exclusions64 = enumerate_leaves(tables, PROFILE64)
        self.assertEqual([leaf["path"] for leaf in leaves32],
                         [[("OPCODE", 0), ("MODE", 1)]])
        self.assertEqual([leaf["path"] for leaf in leaves64],
                         [[("OPCODE", 0), ("MODE", 2)]])
        self.assertEqual(
            {item["reason"] for item in exclusions32},
            {"mode-16", "mode-unsupported"})
        self.assertEqual(
            {item["reason"] for item in exclusions64},
            {"mode-16", "mode-unsupported"})

    def test_unknown_branch_in_default_walk_fails(self) -> None:
        tables = self._opcode_tables(
            ("filter", "MODE_CENTAUR", 0),
            [("def", 0, 1), ("def", 0, 2), ("def", 0, 3)])
        with self.assertRaises(AuditError):
            enumerate_leaves(tables, PROFILE32)

    def test_resolve_vector_encodings_and_three_d_now(self) -> None:
        vex = resolve_path([
            ("OPCODE", 0xC4), ("VEX", 7), ("OPCODE", 0x58)])
        self.assertEqual(vex["encoding"], "VEX")
        self.assertEqual(vex["map"], "0F38")
        self.assertEqual(vex["vector_pp"], 1)
        self.assertEqual(vex["opcodes"], [0x58])
        self.assertEqual(vex["vector_prefix"], 0xC4)
        evex = resolve_path([
            ("OPCODE", 0x62), ("EMVEX", 11), ("OPCODE", 0x10)])
        self.assertEqual((evex["encoding"], evex["map"], evex["vector_pp"]),
                         ("EVEX", "0F38", 1))
        mvex = resolve_path([
            ("OPCODE", 0x62), ("EMVEX", 39), ("OPCODE", 0x58)])
        self.assertEqual((mvex["encoding"], mvex["map"]),
                         ("MVEX", "0F38"))
        xop = resolve_path([
            ("OPCODE", 0x8F), ("XOP", 4), ("OPCODE", 0x04)])
        self.assertEqual((xop["encoding"], xop["map"], xop["vector_pp"]),
                         ("XOP", "XOP8", 1))
        three_d_now = resolve_path([
            ("OPCODE", 0x0F), ("OPCODE", 0x0F), ("OPCODE", 0x0C)])
        self.assertEqual((three_d_now["encoding"], three_d_now["map"]),
                         ("3DNOW", "0F0F"))
        self.assertEqual(three_d_now["opcodes"], [0x0F, 0x0F, 0x0C])
        legacy = resolve_path([
            ("OPCODE", 0x0F), ("OPCODE", 0x38), ("OPCODE", 0x20)])
        self.assertEqual((legacy["encoding"], legacy["map"], legacy["opcodes"]),
                         ("LEGACY", "0F38", [0x0F, 0x38, 0x20]))

    def test_canonical_selectors_collapse_register_indices(self) -> None:
        resolved = {"encoding": "LEGACY", "vector_pp": None}
        first = canonical_selectors([
            ("MODRM_MOD_COMPACT", 0), ("MODRM_REG", 0), ("MODRM_RM", 0)],
            32, resolved)
        second = canonical_selectors([
            ("MODRM_MOD_COMPACT", 0), ("MODRM_REG", 7), ("MODRM_RM", 5)],
            32, resolved)
        self.assertEqual(first, ("mod:reg",))
        self.assertEqual(first, second)
        memory = canonical_selectors([
            ("MODRM_MOD_COMPACT", 1), ("MODRM_REG", 2), ("MODRM_RM", 3)],
            32, resolved)
        self.assertEqual(memory, ("mod:mem",))
        self.assertNotEqual(first, memory)

    def test_canonical_selectors_keep_prefix_and_width_variants(self) -> None:
        resolved = {"encoding": "LEGACY", "vector_pp": None}
        self.assertEqual(
            canonical_selectors([("MANDATORY_PREFIX", 2)], 32, resolved),
            ("mandatory:66",))
        self.assertNotEqual(
            canonical_selectors([("MANDATORY_PREFIX", 2)], 32, resolved),
            canonical_selectors([("MANDATORY_PREFIX", 3)], 32, resolved))
        self.assertEqual(
            canonical_selectors([("REX_W", 1)], 64, resolved), ("w:1",))
        self.assertNotEqual(
            canonical_selectors([("OPERAND_SIZE", 1)], 64, resolved),
            canonical_selectors([("OPERAND_SIZE", 2)], 64, resolved))
        vex_resolved = resolve_path([
            ("OPCODE", 0xC4), ("VEX", 7), ("OPCODE", 0x58)])
        self.assertIn("pp:1", canonical_selectors([
            ("OPCODE", 0xC4), ("VEX", 7), ("OPCODE", 0x58)],
            32, vex_resolved))

    def test_exclusion_reasons_cover_mode_constraints(self) -> None:
        legacy = {"encoding": "LEGACY", "vector_prefix": None, "map": "DEFAULT"}
        self.assertEqual(
            exclusion_reason(32, legacy, {"REX_W": [1]}, ("w:1",)),
            "rex-requires-long-64")
        self.assertEqual(
            exclusion_reason(64, legacy, {"ADDRESS_SIZE": [0]}, ("asz:0",)),
            "address-size-index-0-requires-long-64")
        self.assertEqual(
            exclusion_reason(32, legacy, {"OPERAND_SIZE": [2]}, ("osz:2",)),
            "operand-size-index-2-requires-long-64")
        self.assertEqual(
            exclusion_reason(64, legacy, {"REX_W": [0], "OPERAND_SIZE": [2]},
                             ("osz:w", "w:0")),
            "operand-size-index-2-requires-w1")
        c5 = {"encoding": "VEX", "vector_prefix": 0xC5, "map": "0F38"}
        self.assertEqual(
            exclusion_reason(64, c5, {"REX_W": [0], "REX_B": [0]}, ()),
            "vex2-fixed-field")
        self.assertEqual(
            exclusion_reason(32, legacy, {},
                             ("group1:1", "mandatory:none")),
            "prefix-contradiction-none-with-group1")
        self.assertEqual(
            exclusion_reason(32, legacy, {"OPERAND_SIZE": [0]},
                             ("mandatory:none",)),
            "prefix-contradiction-osz-without-66")


def _candidate(
    *,
    mode: int = 64,
    encoding: str = "LEGACY",
    map_name: str = "DEFAULT",
    opcodes: tuple[int, ...] = (0x01,),
    path: list[tuple[str, int]] | None = None,
    raw: dict[str, list[int]] | None = None,
    selectors: tuple[str, ...] = (),
    vector_prefix: int | None = None,
    vector_pp: int | None = None,
) -> LeafCandidate:
    return LeafCandidate(
        path=list(path or [("OPCODE", opcodes[0])]),
        mode=mode,
        encoding=encoding,
        map=map_name,
        opcodes=list(opcodes),
        definition_id=1,
        definition_encoding_class=1,
        selectors=selectors,
        raw=raw or {},
        vector_prefix=vector_prefix,
        vector_pp=vector_pp,
    )


class WitnessTests(unittest.TestCase):
    def test_legacy_register_and_memory_modrm_variants(self) -> None:
        register = _candidate(
            path=[("OPCODE", 0x01), ("MODRM_MOD_COMPACT", 0)],
            raw={"MODRM_MOD_COMPACT": [0], "MODRM_REG": [0], "MODRM_RM": [0]})
        memory = _candidate(
            path=[("OPCODE", 0x01), ("MODRM_MOD_COMPACT", 1)],
            raw={"MODRM_MOD_COMPACT": [1], "MODRM_REG": [0], "MODRM_RM": [0]})
        reg_witnesses = generate_witness_variants(register, INFO_MODRM, 0)
        mem_witnesses = generate_witness_variants(memory, INFO_MODRM, 0)
        self.assertEqual(reg_witnesses[0][:2], b"\x01\xc0")
        self.assertEqual(mem_witnesses[0][:2], b"\x01\x40")
        self.assertNotEqual(reg_witnesses[0], mem_witnesses[0])

    def test_mandatory_prefix_and_mode_width(self) -> None:
        prefixed = _candidate(
            path=[("OPCODE", 0x01), ("MANDATORY_PREFIX", 2),
                  ("MODRM_MOD_COMPACT", 0)],
            raw={"MANDATORY_PREFIX": [2], "MODRM_MOD_COMPACT": [0],
                 "MODRM_REG": [0], "MODRM_RM": [0]})
        self.assertTrue(
            generate_witness_variants(prefixed, INFO_MODRM, 0)[0].startswith(
                b"\x66\x01"))
        wide = _candidate(
            path=[("OPCODE", 0x01), ("OPERAND_SIZE", 2),
                  ("MODRM_MOD_COMPACT", 0)],
            raw={"OPERAND_SIZE": [2], "MODRM_MOD_COMPACT": [0],
                 "MODRM_REG": [0], "MODRM_RM": [0]})
        self.assertTrue(
            generate_witness_variants(wide, INFO_MODRM, 0)[0].startswith(
                b"\x48\x01"))

    def test_mandatory_fallback_tries_candidate_prefixes(self) -> None:
        fallback = _candidate(
            mode=32,
            opcodes=(0x6D,),
            path=[("OPCODE", 0x6D), ("MANDATORY_PREFIX", 0),
                  ("OPERAND_SIZE", 0)],
            raw={"MANDATORY_PREFIX": [0], "OPERAND_SIZE": [0]})
        witnesses = generate_witness_variants(
            fallback, EncodingInfo(flags=0, has_modrm=False, force_reg_form=False), 0)
        self.assertTrue(any(item.startswith(b"\x66\x6d") for item in witnesses))

    def test_three_d_now_places_opcode_after_modrm(self) -> None:
        three_d_now = _candidate(
            mode=32, encoding="3DNOW", map_name="0F0F",
            opcodes=(0x0F, 0x0F, 0x0C),
            path=[("MODRM_MOD_COMPACT", 0)],
            raw={"MODRM_MOD_COMPACT": [0], "MODRM_REG": [0], "MODRM_RM": [0]})
        witnesses = generate_witness_variants(three_d_now, INFO_MODRM, 0)
        self.assertTrue(witnesses[0].startswith(b"\x0f\x0f\xc0\x0c"))

    def test_vex2_prefix_bits(self) -> None:
        vex = _candidate(
            encoding="VEX", map_name="0F", opcodes=(0x58,),
            path=[("OPCODE", 0xC5), ("VEX", 2), ("OPCODE", 0x58),
                  ("MODRM_MOD_COMPACT", 0)],
            raw={"REX_W": [0], "REX_B": [0], "VECTOR_LENGTH": [0],
                 "MODRM_MOD_COMPACT": [0], "MODRM_REG": [0], "MODRM_RM": [0]},
            vector_prefix=0xC5, vector_pp=0)
        witnesses = generate_witness_variants(vex, INFO_MODRM, 0)
        self.assertTrue(witnesses[0].startswith(b"\xc5\xf8\x58"))

    def test_width_exploration_adds_legacy_prefix_variants(self) -> None:
        candidate = _candidate(
            mode=64,
            path=[("OPCODE", 0x01), ("MODRM_MOD_COMPACT", 0)],
            raw={"MODRM_MOD_COMPACT": [0], "MODRM_REG": [0], "MODRM_RM": [0]})
        witnesses = generate_witness_variants(
            candidate, INFO_MODRM, 0, explore_widths=True)
        prefixes = {witness[:3] for witness in witnesses}
        self.assertIn(b"\x01\xc0\x00", prefixes)
        self.assertIn(b"\x66\x01\xc0", prefixes)
        self.assertIn(b"\x48\x01\xc0", prefixes)


class NormalizationTests(unittest.TestCase):
    def test_mnemonic_aliases(self) -> None:
        self.assertEqual(normalize.normalize_mnemonic("JE", "xendiza"),
                         ("JZ", True))
        self.assertEqual(normalize.normalize_mnemonic("jz", "reference"),
                         ("JZ", True))
        self.assertEqual(normalize.normalize_mnemonic("sal", "reference"),
                         ("SHL", True))
        self.assertEqual(normalize.normalize_mnemonic("xlatb", "xendiza"),
                         ("XLAT", True))
        self.assertEqual(normalize.normalize_mnemonic("ID_42", "xendiza"),
                         ("ID_42", False))

    def test_immediate_width_mapping(self) -> None:
        for width in ("32", "64"):
            self.assertFalse(normalize.operands_match(f"imm:{width}", "imm:8"))
            self.assertFalse(normalize.operands_match("imm:8", f"imm:{width}"))
        self.assertTrue(normalize.operands_match("imm:8", "imm:8"))
        self.assertFalse(normalize.operands_match("imm:16", "imm:8"))

    def test_abstract_memory_and_rm_wildcards(self) -> None:
        token, mapped = normalize.normalize_xendiza_operand("m")
        self.assertEqual((token, mapped), ("mem:any", True))
        self.assertTrue(normalize.operands_match("mem:16", "mem:any"))
        self.assertTrue(normalize.operands_match("reg:32", "rm:32"))
        self.assertTrue(normalize.operands_match("mem:32", "rm:32"))
        self.assertFalse(normalize.operands_match("reg:32", "rm:16"))
        self.assertEqual(
            normalize.normalize_xendiza_operand("m32_vsib"), ("mem:32:vsib", True))

    def test_operand_ordering_is_significant(self) -> None:
        reference = ["reg:GPR32:32:eax", "imm:8:abs"]
        ordered = ["r32", "imm8"]
        reversed_order = ["imm8", "r32"]
        self.assertEqual(normalize.compare_operands(reference, ordered), [])
        self.assertNotEqual(
            normalize.compare_operands(reference, reversed_order), [])

    def test_unmapped_values_are_flagged(self) -> None:
        fields = normalize.compare_operands(
            ["reg:GPR32:32:eax"], ["OP_999"])
        self.assertTrue(any("unmapped-xendiza" in field for field in fields))
        fields = normalize.compare_instruction(
            {"status": "OK", "length": 1, "mnemonic": "nop", "operands": []},
            {"ok": True, "length": 1, "mnemonic": "ID_7", "operands": []})
        self.assertTrue(any("unmapped-xendiza" in field for field in fields))

    def test_five_operand_fixture_is_visible(self) -> None:
        reference = {
            "status": "OK", "length": 6, "mnemonic": "valignd",
            "visible": 5, "operands": [
                "reg:XMM:128:xmm0", "reg:MASK:64:k0",
                "reg:XMM:128:xmm0", "reg:XMM:128:xmm0", "imm:8:abs",
            ],
        }
        xendiza = {
            "ok": True, "length": 6, "mnemonic": "VALIGND",
            "operands": ["xmm", "xmm", "xmm", "imm8"],
        }
        self.assertEqual(len(reference["operands"]), 5)
        fields = normalize.compare_operands(
            reference["operands"], xendiza["operands"])
        self.assertIn("operand_count", fields)


def _ref(
    *,
    status: str = "OK",
    length: int = 2,
    mnemonic: str = "add",
    operands: list[str] | None = None,
    visible: int | None = None,
    category: str = "BINARY",
    modrm_offset: int = 0,
) -> dict:
    ops = operands if operands is not None else [
        "reg:GPR32:32:eax", "reg:GPR32:32:eax"]
    return {
        "status": status,
        "length": length,
        "mnemonic": mnemonic,
        "visible": len(ops) if visible is None else visible,
        "total": len(ops),
        "category": category,
        "isa_set": "I86",
        "operands": ops,
        "modrm_offset": modrm_offset,
    }


def _actual(
    *,
    ok: bool = True,
    valid: bool | None = None,
    length: int = 2,
    error: int | None = None,
    raw: int = 0x40000000aa550072,
    mnemonic: str = "ADD",
    operands: list[str] | None = None,
    opcode: int = 1,
) -> dict:
    ops = operands if operands is not None else ["r32", "r32"]
    if valid is None:
        valid = ok
    if error is None:
        if valid:
            error = 0
        elif length >= 0xE0:
            error = length
        else:
            error = 0xE0
    return {
        "raw": raw,
        "valid": valid,
        "ok": valid,
        "length": length,
        "error": error,
        "opcode": opcode,
        "operand_count": len(ops),
        "mnemonic": mnemonic,
        "operands": ops,
    }


class ClassificationTests(unittest.TestCase):
    @staticmethod
    def _tier_actual(**overrides: object) -> dict:
        actual = {
            "raw": 2 | (5 << 8) | (1 << 16) | (12 << 32) | (39 << 42) | (2 << 62),
            "valid": True,
            "ok": True,
            "length": 2,
            "error": 0,
            "isa": 5,
            "is_full": True,
            "is_isa_only": False,
            "tier": "full",
            "opcode": 1,
            "identity": ((1 << 16) | (12 << 32) | (39 << 42) | (2 << 62)) >> 16,
            "operand_count": 2,
            "operands": [12, 21],
            "operand_probes": [12, 39, 0xFFFF, 0xFFFF, 0xFFFF],
            "operand_tokens": ["reg:32", "mem:32"],
        }
        actual.update(overrides)
        if actual["valid"]:
            actual["raw"] = (
                (actual["raw"] & ~0xFFFF)
                | int(actual["length"])
                | (int(actual["isa"]) << 8))
        return actual

    @staticmethod
    def _tier_expected(**overrides: object) -> dict:
        expected = {
            "length": 2,
            "isa": 5,
            "tier": "full",
            "opcode": 1,
            "identity": None,
            "operands": ["reg:32", "mem:32"],
        }
        expected.update(overrides)
        return expected

    def _classify_tier(self, actual: dict | None = None,
                       expected: dict | None = None,
                       cpp_bytes: dict | None = None) -> dict:
        cpp = actual or self._tier_actual()
        return classify.classify_form(
            _ref(), cpp, cpp, expected=expected or self._tier_expected(),
            cpp_bytes_result=cpp_bytes if cpp_bytes is not None else cpp)

    def test_tiered_wrong_isa_is_mismatch(self) -> None:
        result = self._classify_tier(self._tier_actual(isa=6))
        self.assertEqual(result["outcome"], "mismatch")
        self.assertIn("isa", result["fields"])

    def test_tiered_wrong_tier_is_mismatch(self) -> None:
        result = self._classify_tier(self._tier_actual(
            is_isa_only=True, is_full=False, tier="isa-only"))
        self.assertEqual(result["outcome"], "mismatch")
        self.assertIn("tier", result["fields"])

    def test_tiered_operand_swap_is_mismatch(self) -> None:
        result = self._classify_tier(
            self._tier_actual(operand_tokens=["mem:32", "reg:32"]))
        self.assertEqual(result["outcome"], "mismatch")
        self.assertIn("operands", result["fields"])

    def test_tiered_length_drift_is_mismatch(self) -> None:
        result = self._classify_tier(self._tier_actual(length=3))
        self.assertEqual(result["outcome"], "mismatch")
        self.assertIn("length", result["fields"])

    def test_tiered_three_apis_disagree_byte_overload(self) -> None:
        cpp_bytes = self._tier_actual(identity=0, opcode=0)
        result = self._classify_tier(cpp_bytes=cpp_bytes)
        self.assertEqual(result["outcome"], "api-divergence")

    def test_tiered_isa_only_requires_zero_high_bits(self) -> None:
        expected = self._tier_expected(tier="isa-only", opcode=0,
                                       identity=0, operands=[])
        actual = self._tier_actual(
            is_full=False, is_isa_only=True, tier="isa-only", opcode=0,
            identity=0, operand_count=0, operands=[], operand_tokens=[],
            raw=2 | (5 << 8))
        result = self._classify_tier(actual, expected)
        self.assertEqual(result["outcome"], "matched")
        bad = self._tier_actual(
            is_full=False, is_isa_only=True, tier="isa-only", opcode=0,
            identity=0, operand_count=0, operands=[], operand_tokens=[],
            raw=2 | (5 << 8))
        bad["raw"] |= 1 << 20
        result = self._classify_tier(bad, expected)
        self.assertIn("high-48-bits", result["fields"])

    def test_probe_wrong_error_and_leaked_fields(self) -> None:
        reference = _ref(status="NO_MORE_DATA", length=0)
        wrong_error = self._tier_actual(
            raw=0xE2 << 8, valid=False, ok=False, length=0, error=0xE2,
            isa=0, is_full=False, is_isa_only=False, opcode=0, identity=0,
            operand_count=0, operands=[], operand_tokens=[],
            operand_probes=[0xFFFF] * 5)
        result = classify.classify_probe(reference, wrong_error, wrong_error)
        self.assertEqual(result["outcome"], "error-mismatch")
        leaked = dict(wrong_error, raw=(0xE2 << 8) | 0x22,
                      length=2)
        result = classify.classify_probe(reference, leaked, wrong_error)
        self.assertEqual(result["outcome"], "api-divergence")
        both = dict(leaked)
        result = classify.classify_probe(reference, both, both)
        self.assertEqual(result["outcome"], "error-mismatch")
        clean_but_leaked = self._tier_actual(
            raw=0xE1 << 8, valid=False, ok=False, length=0, error=0xE1,
            isa=0, is_full=False, is_isa_only=False, opcode=0, identity=0,
            operand_count=0, operands=[], operand_tokens=[],
            operand_probes=[5, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF])
        result = classify.classify_probe(
            reference, clean_but_leaked, clean_but_leaked)
        self.assertEqual(result["outcome"], "leaked-success-fields")
        self.assertTrue(result["leaked_success_fields"])

    def test_matched(self) -> None:
        result = classify.classify_form(_ref(), _actual(), _actual())
        self.assertEqual(result["outcome"], "matched")

    def test_missing(self) -> None:
        result = classify.classify_form(
            _ref(), _actual(ok=False, length=0xE2, mnemonic="INVALID_OPCODE", operands=[]),
            _actual(ok=False, length=0xE2, mnemonic="INVALID_OPCODE", operands=[]))
        self.assertEqual(result["outcome"], "missing")
        self.assertIn("validity", result["fields"])

    def test_mismatch_keeps_intentional_differences(self) -> None:
        result = classify.classify_form(
            _ref(), _actual(mnemonic="SUB"), _actual(mnemonic="SUB"))
        self.assertEqual(result["outcome"], "mismatch")
        self.assertTrue(any(field.startswith("mnemonic:")
                            for field in result["fields"]))

    def test_api_divergence_detects_fifth_operand_only(self) -> None:
        four = ["r32", "r32", "r32", "r32"]
        five = four + ["imm8"]
        result = classify.classify_form(
            _ref(visible=4, operands=four),
            _actual(operands=five, valid=True, error=0),
            _actual(operands=four, valid=True, error=0))
        self.assertEqual(result["outcome"], "api-divergence")
        self.assertEqual(result["fields"], ["api-divergence"])

    def test_api_divergence_detects_error_code_only(self) -> None:
        c = _actual(ok=False, valid=False, length=0, error=0xE1,
                    mnemonic="INVALID_OPCODE", operands=[])
        cpp = dict(c, error=0xE2)
        result = classify.classify_form(_ref(), c, cpp)
        self.assertEqual(result["outcome"], "api-divergence")
        self.assertFalse(classify.xendiza_accepts(dict(c, error=0xE0, valid=True)))

    def test_api_results_agree_includes_raw_and_status(self) -> None:
        c = _actual()
        self.assertTrue(classify.api_results_agree(c, dict(c)))
        self.assertFalse(classify.api_results_agree(c, dict(c, raw=c["raw"] + 1)))
        self.assertFalse(classify.api_results_agree(c, dict(c, valid=False)))
        self.assertFalse(classify.api_results_agree(c, dict(c, error=0xE0)))

    def test_unrepresentable_precedes_missing_and_mismatch(self) -> None:
        six = ["reg:XMM:128:xmm0", "reg:MASK:64:k0", "reg:XMM:128:xmm0",
               "reg:XMM:128:xmm0", "reg:XMM:128:xmm0", "imm:8:abs"]
        reference = _ref(visible=6, operands=six)
        missing = classify.classify_form(
            reference, _actual(ok=False, length=0xE2, mnemonic="INVALID_OPCODE",
                               operands=[]),
            _actual(ok=False, length=0xE2, mnemonic="INVALID_OPCODE",
                    operands=[]))
        self.assertEqual(missing["outcome"], "unrepresentable")
        mismatch = classify.classify_form(reference, _actual(), _actual())
        self.assertEqual(mismatch["outcome"], "unrepresentable")

    def test_api_divergence_precedes_unrepresentable(self) -> None:
        six = ["reg:XMM:128:xmm0", "reg:MASK:64:k0", "reg:XMM:128:xmm0",
               "reg:XMM:128:xmm0", "reg:XMM:128:xmm0", "imm:8:abs"]
        result = classify.classify_form(
            _ref(visible=6, operands=six),
            _actual(length=6, operands=["xmm", "xmm", "xmm", "imm8"]),
            _actual(length=7, operands=["xmm", "xmm", "xmm", "imm8"]))
        self.assertEqual(result["outcome"], "api-divergence")

    def test_unresolved_reason_precedes_everything(self) -> None:
        result = classify.classify_form(
            _ref(), _actual(), _actual(), unresolved_reason="no witness")
        self.assertEqual(result["outcome"], "unresolved")
        self.assertEqual(result["reasons"], ["no witness"])

    def test_reference_error_is_unresolved(self) -> None:
        result = classify.classify_form(
            _ref(status="DECODING_ERROR"), _actual(), _actual())
        self.assertEqual(result["outcome"], "unresolved")

    def test_negative_probe_classification(self) -> None:
        reference = _ref(status="NO_MORE_DATA", length=0)
        false_acceptance = classify.classify_probe(
            reference, _actual(ok=True, length=2), _actual(ok=True, length=2))
        self.assertEqual(false_acceptance["outcome"], "false-acceptance")
        self.assertTrue(false_acceptance["false_acceptance"])
        rejected = classify.classify_probe(
            reference,
            _actual(ok=False, length=0xE1, mnemonic="INVALID_OPCODE", operands=[]),
            _actual(ok=False, length=0xE1, mnemonic="INVALID_OPCODE", operands=[]))
        self.assertEqual(rejected["outcome"], "rejected")
        divergent = classify.classify_probe(
            reference, _actual(ok=True, length=2), _actual(ok=False, length=0xE1))
        self.assertEqual(divergent["outcome"], "api-divergence")
        self.assertTrue(divergent["api_divergent"])
        with self.assertRaises(ValueError):
            classify.classify_probe(_ref(status="OK"), _actual(), _actual())


class ProbeTests(unittest.TestCase):
    def _record(self) -> dict:
        return {
            "form_key": "mode=32;form=reg:32",
            "mode": 32,
            "mode_id": "legacy-32",
            "witness_bytes": bytes.fromhex("00d0"),
            "reference": {"length": 2, "modrm_offset": 1},
        }

    def test_reserved_selector_candidates(self) -> None:
        record = self._record()
        candidates = probes.reserved_selector_candidates(record)
        self.assertEqual(len(candidates), 7)
        self.assertEqual({candidate["kind"] for candidate in candidates},
                         {"reserved-selector"})
        for candidate in candidates:
            self.assertEqual(len(candidate["bytes"]), 2)
            self.assertEqual(candidate["bytes"][0], 0x00)
            reg = (candidate["bytes"][1] >> 3) & 7
            self.assertEqual(reg, candidate["selector_reg"])
            self.assertNotEqual(reg, (0xd0 >> 3) & 7)

    def test_truncation_candidate(self) -> None:
        candidate = probes.truncation_candidate(self._record())
        self.assertIsNotNone(candidate)
        assert candidate is not None
        self.assertEqual(candidate["bytes"], b"\x00")
        self.assertEqual(candidate["kind"], "truncation")

    def test_boundary_candidates(self) -> None:
        candidates = probes.boundary_candidates(64, "long-64")
        self.assertEqual([len(item["bytes"]) for item in candidates], [15, 16, 14])
        self.assertEqual([item["kind"] for item in candidates],
                         ["boundary-15", "boundary-16", "boundary-truncated"])

    def test_select_negative_probes(self) -> None:
        candidates = [
            {"probe_id": "a", "kind": "reserved-selector", "form_key": "f"},
            {"probe_id": "b", "kind": "reserved-selector", "form_key": "f"},
            {"probe_id": "c", "kind": "truncation", "form_key": "f"},
        ]
        reference_results = {
            "a": {"status": "OK"},
            "b": {"status": "DECODING_ERROR"},
            "c": {"status": "NO_MORE_DATA"},
        }
        selected = probes.select_negative_probes(candidates, reference_results)
        self.assertEqual([item["probe_id"] for item in selected], ["b", "c"])
        self.assertIn("reference", selected[0])


def _record(
    mode_id: str,
    mode: int,
    key: str,
    outcome: str,
    *,
    reference: dict | None = None,
    witness: str = "",
    category: str = "BINARY",
) -> dict:
    reference = reference or _ref(category=category)
    return {
        "mode_id": mode_id,
        "mode": mode,
        "base_key": key,
        "form_key": key,
        "encoding": "LEGACY",
        "map": "DEFAULT",
        "opcode_hex": "90",
        "definition_id": 1,
        "selectors": [],
        "operand_form": "",
        "witness_hex": witness,
        "witness_bytes": bytes.fromhex(witness) if witness else b"",
        "reference": reference,
        "c": _actual(),
        "cpp": _actual(),
        "cpp_bytes": _actual(),
        "expected": {
            "length": reference.get("length", 2),
            "isa": 1,
            "tier": "full",
            "opcode": 1,
            "identity": 1 << 16 | 2 << 46,
            "operands": ["reg:32", "reg:32"],
        },
        "expected_tier": "full",
        "outcome": outcome,
        "reasons": [],
        "fields": [],
    }


class ReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.records = [
            _record("legacy-32", 32, "z-key", "matched", witness="90"),
            _record("legacy-32", 32, "a-key", "missing", witness="00d0",
                    reference=_ref(category="BINARY")),
            _record("long-64", 64, "m-key", "unrepresentable", witness="660f1ec0",
                    reference=_ref(visible=6, operands=[
                        "reg:XMM:128:xmm0", "reg:MASK:64:k0", "reg:XMM:128:xmm0",
                        "reg:XMM:128:xmm0", "reg:XMM:128:xmm0", "imm:8:abs"],
                        category="AVX512")),
            _record("long-64", 64, "b-key", "mismatch", witness="00c1",
                    reference=_ref(category="BINARY")),
        ]
        self.records[1]["c"] = _actual(ok=False, length=0xE2,
                                       mnemonic="INVALID_OPCODE", operands=[])
        self.records[1]["cpp"] = dict(self.records[1]["c"])
        self.records[2]["c"] = _actual(length=3, operands=["xmm", "xmm", "xmm"])
        self.records[2]["cpp"] = dict(self.records[2]["c"])
        self.records[3]["cpp"]["mnemonic"] = "SUB"
        self.records[3]["c"]["mnemonic"] = "SUB"
        self.probes = [{
            "probe_id": "probe-1", "kind": "truncation", "mode": 32,
            "mode_id": "legacy-32", "bytes_hex": "00",
            "reference": _ref(status="NO_MORE_DATA", length=0),
            "c": _actual(), "cpp": _actual(), "cpp_bytes": _actual(),
            "outcome": "false-acceptance",
            "reference_status": "NO_MORE_DATA", "api_divergent": False,
            "false_acceptance": True,
            "expected_error": 0xE1, "error_mismatch": False,
            "leaked_success_fields": False,
        }]
        self.exclusions = [{
            "mode_id": "legacy-32", "mode": 32,
            "reason": "mode-compact", "path": [["MODE", 0]],
        }]

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_reconcile_and_write_reports(self) -> None:
        self.assertEqual(report.reconcile(self.records, self.probes,
                                          self.exclusions), [])
        first = self.root / "first"
        coverage = report.write_reports(
            first, self.records, self.probes, self.exclusions,
            {"zydis": {"version": "v", "revision": "r"},
             "zycore": {"version": "v", "revision": "r"},
             "xendiza": {"revision": "r", "dirty": False},
             "normalization_version": 1, "seed": 0},
            [PROFILE32, PROFILE64], mode_order=["legacy-32", "long-64"])
        expected_files = {
            "zydis_inventory.csv", "coverage.json", "missing.csv",
            "mismatch.csv", "coverage.md",
        }
        self.assertEqual({path.name for path in first.iterdir()}, expected_files)
        self.assertEqual(coverage["summary"]["candidate_count"], 4)
        self.assertEqual(coverage["schema"], 2)
        self.assertEqual(coverage["api_token_format"], 2)
        self.assertFalse(coverage["historical_five_slot"])
        self.assertEqual(coverage["summary"]["outcomes"], {
            "matched": 1, "missing": 1, "unrepresentable": 1, "mismatch": 1})
        self.assertEqual(coverage["summary"]["by_tier"]["full"], {
            "matched": 1, "missing": 1, "unrepresentable": 1, "mismatch": 1})
        for mode_id, info in coverage["summary"]["by_mode"].items():
            self.assertEqual(info["candidate_count"], sum(info["outcomes"].values()))
            self.assertEqual(
                sum(sum(counter.values()) for counter in info["by_family"].values()),
                info["candidate_count"])
        self.assertEqual(coverage["summary"]["negative_probes"]
                         ["false_acceptance_count"], 1)
        with (first / "zydis_inventory.csv").open(encoding="utf-8", newline="") as file:
            import csv
            rows = list(csv.DictReader(file))
        self.assertEqual([row["mode_id"] for row in rows],
                         ["legacy-32", "legacy-32", "long-64", "long-64"])
        self.assertEqual([row["base_key"] for row in rows[:2]],
                         ["a-key", "z-key"])
        with (first / "missing.csv").open(encoding="utf-8", newline="") as file:
            import csv
            missing_rows = list(csv.DictReader(file))
        self.assertEqual(len(missing_rows), 1)
        second = self.root / "second"
        report.write_reports(
            second, self.records, self.probes, self.exclusions,
            {"zydis": {"version": "v", "revision": "r"},
             "zycore": {"version": "v", "revision": "r"},
             "xendiza": {"revision": "r", "dirty": False},
             "normalization_version": 1, "seed": 0},
            [PROFILE32, PROFILE64], mode_order=["legacy-32", "long-64"])
        for name in expected_files:
            self.assertEqual((first / name).read_bytes(),
                             (second / name).read_bytes(), name)
        markdown = (first / "coverage.md").read_text(encoding="utf-8")
        self.assertIn("# Zydis decode coverage audit", markdown)
        self.assertIn("False acceptances", markdown)
        self.assertIn("By expected tier", markdown)

    def test_reconcile_detects_duplicate_and_invalid_outcomes(self) -> None:
        duplicate = self.records + [dict(self.records[0])]
        self.assertTrue(any("duplicate" in error
                            for error in report.reconcile(duplicate, [], [])))
        bad = [dict(self.records[0], outcome="nonsense")]
        self.assertTrue(any("invalid outcome" in error
                            for error in report.reconcile(bad, [], [])))
        bad_probe = [dict(self.probes[0],
                          reference=_ref(status="OK", length=1))]
        self.assertTrue(any("accepted by reference" in error
                            for error in report.reconcile([], bad_probe, [])))
        no_tier = [dict(self.records[0], expected_tier=None)]
        self.assertTrue(any("expected tier" in error
                            for error in report.reconcile(no_tier, [], [])))

    def test_report_status_uses_error_field_not_length(self) -> None:
        self.assertEqual(report.xendiza_status_name({"valid": True, "error": 0,
                                                     "length": 2}), "OK")
        self.assertEqual(report.xendiza_status_name({"valid": False, "error": 0,
                                                     "length": 2}), "UNKNOWN_ERROR")
        for code, name in (
            (0xE0, "UNKNOWN_ERROR"),
            (0xE1, "INSUFFICIENT_BUFFER"),
            (0xE2, "UNDEFINED_INSTRUCTION"),
            (0xE3, "UNIMPLEMENTED_DISASM"),
        ):
            self.assertEqual(report.xendiza_status_name(
                {"valid": False, "error": code, "length": 0}), name)
        self.assertEqual(report.xendiza_status_name(
            {"valid": False, "error": 0xE4, "length": 0}), "ERROR_0xe4")
        rows = report._inventory_row(self.records[1])
        self.assertEqual(rows["xendiza_c_status"], "UNDEFINED_INSTRUCTION")
        self.assertEqual(rows["xendiza_c_error"], 0xE2)
        self.assertEqual(rows["xendiza_c_length"], 0xE2)
        self.assertIn("xendiza_c_raw", report.INVENTORY_COLUMNS)
        self.assertIn("xendiza_cpp_error", report.MISSING_COLUMNS)
        self.assertIn("xendiza_cpp_valid", report.MISMATCH_COLUMNS)
        self.assertIn("xendiza_cpp_bytes_identity", report.INVENTORY_COLUMNS)
        self.assertIn("xendiza_c_operand_tokens", report.MISMATCH_COLUMNS)


class ExitCodeTests(unittest.TestCase):
    def test_exit_codes(self) -> None:
        matched = [{"outcome": "matched"}]
        self.assertEqual(audit_exit_code(matched, []), 0)
        self.assertEqual(audit_exit_code(
            [{"outcome": "unresolved"}], []), 1)
        self.assertEqual(audit_exit_code(
            [{"outcome": "api-divergence"}], []), 1)
        self.assertEqual(audit_exit_code(
            matched, [{"api_divergent": True}]), 1)
        for outcome in ("missing", "mismatch", "unrepresentable"):
            self.assertEqual(audit_exit_code([{"outcome": outcome}], []), 1)
        for outcome in ("false-acceptance", "error-mismatch", "leaked-success-fields"):
            self.assertEqual(audit_exit_code(
                matched, [{"outcome": outcome, "api_divergent": False}]), 1)
        self.assertEqual(audit_exit_code(matched, [{"outcome": "rejected"}]), 0)

    def test_drift_or_bad_results_block_baseline_write(self) -> None:
        records = [_record("long-64", 64, "original", "matched", witness="90")]
        probes = [dict(mode=64, probe_id="p", bytes_hex="0f", outcome="rejected")]
        summary = json.loads((ROOT / "test/data/zydis_audit_production.json").read_text())
        summary["input_sha256"] = report.input_digest(records, probes)
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            path = out / "baseline.json"
            previous = json.dumps(summary).encode()
            path.write_bytes(previous)
            args = SimpleNamespace(compare_baseline=path, write_baseline=path)
            for change in ("missing", "false-acceptance", "form-key", "probe-bytes"):
                row, probe = records[0].copy(), probes[0].copy()
                if change == "missing":
                    row["outcome"] = change
                elif change == "false-acceptance":
                    probe["outcome"] = change
                elif change == "form-key":
                    row["form_key"] = "replacement"
                else:
                    probe["bytes_hex"] = "62"
                current = dict(summary, input_sha256=report.input_digest([row], [probe]))
                result = audit_zydis.finish_audit(args, out, current, [row], [probe], {}, [])
                self.assertEqual(result, 1, change)
                self.assertEqual(path.read_bytes(), previous)
                diagnostics = json.loads((out / "baseline_comparison.json").read_text())
                self.assertEqual(diagnostics["changed"], change in ("form-key", "probe-bytes"))

    def test_three_public_words_and_agreement_flag(self) -> None:
        def fields(word):
            return [f"{word:x}", "1", "3", "0", f"{(word >> 8) & 255:x}",
                    "0", "1", "0", "0", "0"] + ["ffff"] * 5

        def replay(c, cpp, byte, agree):
            line = "\t".join(["q", *fields(c), *fields(cpp), *fields(byte), str(agree)])
            with patch.object(audit_zydis, "_run_helper", return_value=[line]):
                result = audit_zydis.run_harness_batch(
                    Path("harness"), [("q", 64, bytes.fromhex("c5f877"))])
            audit_zydis.check_public_word(result["q"], 0x103, "q")

        replay(0x103, 0x103, 0x103, 1)
        with self.assertRaisesRegex(AuditError, "cpp_bytes"):
            replay(0x103, 0x103, 0x203, 0)
        with self.assertRaisesRegex(AuditError, "agreement"):
            replay(0x103, 0x103, 0x203, 1)
        with self.assertRaisesRegex(AuditError, "expected"):
            polluted = (1 << 32) | 0x103
            replay(polluted, polluted, polluted, 1)


if __name__ == "__main__":
    unittest.main()
