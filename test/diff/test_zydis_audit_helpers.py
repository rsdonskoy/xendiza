#!/usr/bin/env python3
"""Integration tests for the pinned Zydis audit helpers."""

from __future__ import annotations

import argparse
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import audit_zydis
from zydis_audit.classify import classify_form
from zydis_audit.forms import build_leaf_candidates
from zydis_audit.normalize import reference_operand_form
from zydis_audit.tables import load_tables
from zydis_audit.witness import (
    generate_witness_variants,
    parse_encoding_infos,
)

CONFIG: dict[str, Path] = {}


def _verify_witnesses(
    candidate,
    encoding_infos,
) -> tuple[list[bytes], dict[str, dict]]:
    info = encoding_infos[candidate.definition_encoding_class]
    variants = generate_witness_variants(
        candidate, info, level=0, explore_widths=True)
    queries = [
        (f"w{index}", candidate.mode, witness)
        for index, witness in enumerate(variants)
    ]
    trace_results = audit_zydis.run_trace_batch(CONFIG["trace"], queries)
    wanted_fallback = any(
        name == "MANDATORY_PREFIX" and branch == 0
        for name, branch in candidate.path)
    verified: list[tuple[str, bytes]] = []
    for index, witness in enumerate(variants):
        result = trace_results.get(f"w{index}")
        if (result and result["status"] == "OK"
                and result["encoding"] == candidate.encoding
                and result["definition_id"] == candidate.definition_id
                and bool(result["fallback_count"]) == wanted_fallback):
            verified.append((f"w{index}", witness))
    if not verified:
        return [], {}
    reference_queries = [
        (query_id, candidate.mode, witness)
        for query_id, witness in verified
    ]
    references = audit_zydis.run_reference_batch(
        CONFIG["reference"], reference_queries)
    return [witness for _, witness in verified], references


class HelperIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = json.loads(
            (ROOT / "test" / "data" / "zydis_audit_manifest.json").read_text(
                encoding="utf-8"))
        cls.profiles = {profile["id"]: profile
                        for profile in cls.manifest["profiles"]}
        cls.tables = load_tables(CONFIG["source"])
        cls.encoding_infos = parse_encoding_infos(CONFIG["source"])
        cls.candidates = {
            profile_id: build_leaf_candidates(cls.tables, profile)[0]
            for profile_id, profile in cls.profiles.items()
        }

    def _find_candidate(self, profile_id: str, predicate):
        for candidate in self.candidates[profile_id]:
            if predicate(candidate):
                return candidate
        self.fail(f"no candidate found in {profile_id}")

    def test_unprefixed_string_fallbacks(self) -> None:
        for profile_id in self.profiles:
            for opcode in (0x6D, 0x6F, 0xA5, 0xA7, 0xAB, 0xAD, 0xAF):
                candidate = self._find_candidate(
                    profile_id, lambda c: c.encoding == "LEGACY"
                    and c.opcodes == [opcode] and "mandatory:fallback" in c.selectors
                    and "osz:default" in c.selectors)
                witnesses, _ = _verify_witnesses(candidate, self.encoding_infos)
                self.assertIn(bytes([opcode]), [w[:1] for w in witnesses])

    def test_evex_memory_widths_share_a_definition(self) -> None:
        for profile_id in self.profiles:
            candidate = self._find_candidate(
                profile_id, lambda c: c.encoding == "EVEX" and c.definition_id == 24
                and c.opcodes == [0x58] and "vl:512" in c.selectors)
            _, refs = _verify_witnesses(candidate, self.encoding_infos)
            self.assertEqual({r["mnemonic"] for r in refs.values()}, {"vaddps"})
            self.assertEqual({reference_operand_form(r).split(",")[-1]
                              for r in refs.values()}, {"mem:32", "mem:512"})

    def test_vex_prefixes_have_distinct_keys(self) -> None:
        for profile_id in self.profiles:
            keys = set()
            for prefix in (0xC4, 0xC5):
                candidate = self._find_candidate(
                    profile_id, lambda c: c.encoding == "VEX" and c.map == "0F"
                    and c.opcodes == [0x58] and c.vector_prefix == prefix
                    and c.vector_pp == 0 and "mod:reg" in c.selectors
                    and "vl:128" in c.selectors)
                witnesses, refs = _verify_witnesses(candidate, self.encoding_infos)
                self.assertEqual(witnesses[0][0], prefix)
                self.assertEqual({r["mnemonic"] for r in refs.values()}, {"vaddps"})
                keys.add(candidate.base_key())
            self.assertEqual(len(keys), 2)

    def test_sign_extended_immediates_use_encoded_width(self) -> None:
        refs = audit_zydis.run_reference_batch(CONFIG["reference"], [
            ("short", 64, bytes.fromhex("4883c0ff")),
            ("long", 64, bytes.fromhex("4805ffffffff")),
        ])
        self.assertEqual(reference_operand_form(refs["short"]), "reg:64,imm:8")
        self.assertEqual(reference_operand_form(refs["long"]), "reg:64,imm:32")

    def test_mode_dependent_reference_fixtures(self) -> None:
        queries = [
            ("inc32", 32, b"\x40"),
            ("inc64", 64, b"\x40"),
            ("aam32", 32, b"\xd4\x0a"),
            ("aam64", 64, b"\xd4\x0a"),
            ("add32", 32, b"\x00\xd0"),
            ("rexadd", 64, b"\x48\x01\xc0"),
            ("vaddps", 64, bytes.fromhex("c5f858c1")),
            ("pmovsxbw", 32, bytes.fromhex("660f3820c0")),
        ]
        results = audit_zydis.run_reference_batch(CONFIG["reference"], queries)
        self.assertEqual((results["inc32"]["status"], results["inc32"]["length"],
                          results["inc32"]["mnemonic"]), ("OK", 1, "inc"))
        self.assertEqual(results["inc64"]["status"], "NO_MORE_DATA")
        self.assertEqual((results["aam32"]["status"],
                          results["aam32"]["mnemonic"]), ("OK", "aam"))
        self.assertEqual(results["aam64"]["status"], "DECODING_ERROR")
        self.assertEqual((results["add32"]["status"], results["add32"]["length"]),
                         ("OK", 2))
        self.assertEqual((results["rexadd"]["status"],
                          results["rexadd"]["length"]), ("OK", 3))
        self.assertEqual((results["vaddps"]["status"],
                          results["vaddps"]["mnemonic"]), ("OK", "vaddps"))
        self.assertEqual((results["pmovsxbw"]["status"],
                          results["pmovsxbw"]["mnemonic"]), ("OK", "pmovsxbw"))
        self.assertEqual(results["pmovsxbw"]["modrm_offset"], 4)

    def test_trace_helper_records_definition_and_fallback(self) -> None:
        queries = [
            ("vex", 64, bytes.fromhex("c5f858c1")),
            ("evex", 64, bytes.fromhex("62f17c4858c1")),
            ("three_d_now", 32, bytes.fromhex("0f0fc00c")),
            ("fallback", 32, bytes.fromhex("666d")),
        ]
        results = audit_zydis.run_trace_batch(CONFIG["trace"], queries)
        self.assertEqual(results["vex"]["status"], "OK")
        self.assertEqual(results["vex"]["encoding"], "VEX")
        self.assertEqual(results["vex"]["fallback_count"], 0)
        self.assertGreater(results["vex"]["definition_id"], 0)
        self.assertEqual(results["evex"]["encoding"], "EVEX")
        self.assertEqual(results["three_d_now"]["encoding"], "3DNOW")
        self.assertEqual(results["three_d_now"]["length"], 4)
        self.assertEqual(results["fallback"]["encoding"], "LEGACY")
        self.assertGreater(results["fallback"]["fallback_count"], 0)

    def test_single_instruction_harness_recovers_after_error(self) -> None:
        queries = [
            ("empty", 64, b""),
            ("bad", 64, b"\x40"),
            ("good", 32, b"\x00\xd0"),
            ("evex", 64, bytes.fromhex("62f17c4858c1")),
        ]
        results = audit_zydis.run_harness_batch(CONFIG["harness"], queries)
        self.assertFalse(results["empty"]["c"]["ok"])
        self.assertEqual(results["empty"]["c"]["length"], 0)
        self.assertEqual(results["empty"]["c"]["error"], 0xE1)
        self.assertEqual(results["empty"]["cpp"]["raw"],
                         0x000000000000E100)
        self.assertFalse(results["bad"]["c"]["ok"])
        self.assertFalse(results["bad"]["cpp"]["ok"])
        self.assertEqual(results["bad"]["c"]["length"], 0)
        self.assertEqual(results["bad"]["c"]["error"], 0xE1)
        self.assertEqual(results["bad"]["cpp"]["raw"],
                         0x000000000000E100)
        self.assertTrue(results["good"]["c"]["ok"])
        self.assertEqual(results["good"]["c"]["length"], 2)
        self.assertEqual(results["good"]["c"]["error"], 0)
        self.assertEqual(results["good"]["c"]["valid"], True)
        self.assertEqual(results["good"]["c"]["raw"],
                         0x8000641A00076F02)
        self.assertTrue(results["good"]["c"]["is_full"])
        self.assertEqual(results["good"]["c"]["opcode"], 7)
        self.assertEqual(results["good"]["c"]["operand_count"], 2)
        self.assertEqual(results["good"]["c"]["operands"], [0x1A, 0x19])
        self.assertTrue(results["good"]["api_agree"])
        self.assertTrue(results["evex"]["c"]["ok"])
        self.assertEqual(results["evex"]["c"]["length"], 6)
        self.assertEqual(results["evex"]["c"]["error"], 0)
        self.assertTrue(results["evex"]["c"]["is_isa_only"])
        self.assertTrue(results["evex"]["api_agree"])

    def test_shared_mnemonic_register_and_memory_forms(self) -> None:
        profile_id = "legacy-32"
        register = self._find_candidate(
            profile_id,
            lambda c: (c.encoding == "LEGACY" and c.map == "DEFAULT"
                       and c.opcodes == [0x00] and c.selectors == ("mod:reg",)))
        memory = self._find_candidate(
            profile_id,
            lambda c: (c.encoding == "LEGACY" and c.map == "DEFAULT"
                       and c.opcodes == [0x00] and c.selectors == ("mod:mem",)))
        for candidate in (register, memory):
            witnesses, references = _verify_witnesses(candidate,
                                                      self.encoding_infos)
            self.assertTrue(witnesses)
            result = next(iter(references.values()))
            self.assertEqual(result["status"], "OK")
            self.assertEqual(result["mnemonic"], "add")
            form = reference_operand_form(result)
            if candidate is register:
                self.assertEqual(form, "reg:8,reg:8")
            else:
                self.assertEqual(form, "mem:8,reg:8")
        self.assertNotEqual(register.base_key(), memory.base_key())

    def test_operand_width_variants(self) -> None:
        candidate = self._find_candidate(
            "long-64",
            lambda c: (c.encoding == "LEGACY" and c.map == "DEFAULT"
                       and c.opcodes == [0x01] and c.selectors == ("mod:reg",)))
        info = self.encoding_infos[candidate.definition_encoding_class]
        variants = generate_witness_variants(
            candidate, info, level=0, explore_widths=True)
        queries = [
            (f"v{index}", candidate.mode, witness)
            for index, witness in enumerate(variants)
        ]
        trace_results = audit_zydis.run_trace_batch(CONFIG["trace"], queries)
        verified = []
        for index, witness in enumerate(variants):
            result = trace_results.get(f"v{index}")
            if (result and result["status"] == "OK"
                    and result["definition_id"] == candidate.definition_id):
                verified.append((f"v{index}", witness))
        self.assertTrue(verified)
        reference_queries = [
            (query_id, candidate.mode, witness)
            for query_id, witness in verified
        ]
        references = audit_zydis.run_reference_batch(
            CONFIG["reference"], reference_queries)
        forms = {
            reference_operand_form(result)
            for result in references.values() if result["status"] == "OK"
        }
        self.assertTrue({"reg:16,reg:16", "reg:32,reg:32",
                         "reg:64,reg:64"}.issubset(forms))

    def test_five_operand_abi_fixture(self) -> None:
        witness = bytes.fromhex("62f37d0803c000")
        reference = audit_zydis.run_reference_batch(
            CONFIG["reference"], [("five", 32, witness)])["five"]
        self.assertEqual(reference["status"], "OK")
        self.assertEqual(reference["visible"], 5)
        self.assertEqual(len(reference["operands"]), 5)
        actual = audit_zydis.run_harness_batch(
            CONFIG["harness"], [("five", 32, witness)])["five"]
        classification = classify_form(
            reference, actual["c"], actual["cpp"])
        # The full tier exposes at most three operand slots, so a five-operand
        # Zydis definition is not representable as a complete result.
        self.assertEqual(classification["outcome"], "unrepresentable")
        self.assertEqual(classification["fields"], ["abi-operand-capacity"])

    def test_boundary_negative_probes(self) -> None:
        queries = [
            ("fifteen", 32, bytes([0x66] * 14 + [0x90])),
            ("sixteen", 32, bytes([0x66] * 15 + [0x90])),
            ("truncated", 32, bytes([0x66] * 14)),
        ]
        results = audit_zydis.run_reference_batch(CONFIG["reference"], queries)
        self.assertEqual((results["fifteen"]["status"],
                          results["fifteen"]["length"]), ("OK", 15))
        self.assertEqual(results["sixteen"]["status"], "INSTRUCTION_TOO_LONG")
        self.assertEqual(results["truncated"]["status"], "NO_MORE_DATA")


def main() -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--reference", required=True, type=Path)
    parser.add_argument("--trace", required=True, type=Path)
    parser.add_argument("--harness", required=True, type=Path)
    parser.add_argument("--source-dir", required=True, type=Path)
    known, remaining = parser.parse_known_args()
    CONFIG.update({
        "reference": known.reference,
        "trace": known.trace,
        "harness": known.harness,
        "source": known.source_dir,
    })
    unittest.main(argv=[sys.argv[0]] + remaining)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
