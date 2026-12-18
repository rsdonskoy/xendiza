"""Generate the private Zydis instruction-descriptor snapshot.

The generator reads only the pinned portable export and versioned policy
registries.  It emits compact C++ tables, registries, provenance, and a
self-contained resolver.  ``--check`` never modifies the source tree;
``--write`` stages, compile-checks, and replaces managed outputs.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from zydis_descriptor_data import (
    DescriptorEngine,
    DescriptorPath,
    ENCODING_FAMILIES,
    LEGACY_PREFIXES,
    PROFILE_MODE,
    RuleSet,
    Selector,
    read_rules,
)

ROOT = Path(__file__).resolve().parents[2]
EXPECTED_RULES_HASH = (
    "a997ffa1e514fc6a4b83e8289571036b4dec82d005c2d07f5911738212ae8281"
)
GENERATOR_VERSION = 1
NORMALIZATION_VERSION = 2
ZYDIS_REVISION = "a2278f1d254e492f6a6b39f6cb5d1f5d515659dc"
ZYCORE_REVISION = "0b2432ced0884fd152b471d97ecf0258ff4d859f"
DEFAULT_POLICY = ROOT / "test/data/zydis_descriptor_policy.json"
DEFAULT_MAPPING = ROOT / "test/data/zydis_descriptor_mapping.json"
DEFAULT_ISA = ROOT / "test/data/zydis_descriptor_isa_registry.json"
DEFAULT_CONSTRAINTS = ROOT / "test/data/zydis_descriptor_constraints.json"
DEFAULT_OUTPUT = ROOT / "src/generated/zydis"
DEFAULT_INCLUDE = ROOT / "include"
DEFAULT_MANIFEST = ROOT / "test/data/zydis_audit_manifest.json"
MANAGED_FILES = frozenset({
    "LICENSE-Zycore.txt",
    "LICENSE-Zydis.txt",
    "LICENSE.txt",
    "descriptor_constraints.json",
    "descriptor_instruction_registry.json",
    "descriptor_isa_registry.json",
    "descriptor_manifest.json",
    "descriptor_operand_registry.json",
    "descriptor_policy.json",
    "descriptor_resolver.hpp",
    "descriptor_tables.inc",
})
PUBLIC_C_IDS = "xendiza/xendiza_ids.h"
PUBLIC_CPP_IDS = "xendiza/xendiza_ids.hpp"
PUBLIC_MANAGED_FILES = frozenset({PUBLIC_C_IDS, PUBLIC_CPP_IDS})

NODES = [
    "ADDRESS_SIZE", "EMVEX", "EVEX_B", "MANDATORY_PREFIX", "MODE_AMD",
    "MODE_CET", "MODE_CLDEMOTE", "MODE_COMPACT", "MODE_IPREFETCH",
    "MODE_KNC", "MODE_LZCNT", "MODE_MPX", "MODE_TZCNT",
    "MODE_UD0_COMPAT", "MODRM_MOD_COMPACT", "MODRM_REG", "MODRM_RM",
    "MVEX_E", "OPERAND_SIZE", "PREFIX_GROUP1", "REX_B", "REX_W",
    "VECTOR_LENGTH", "VEX", "XOP",
]
NODE_ID = {name: index for index, name in enumerate(NODES)}
DOMAINS = {
    "ADDRESS_SIZE": (0, 2), "EMVEX": (0, 63), "EVEX_B": (0, 1),
    "MANDATORY_PREFIX": (0, 4), "MODE_AMD": (0, 1), "MODE_CET": (0, 1),
    "MODE_CLDEMOTE": (0, 1), "MODE_COMPACT": (0, 1),
    "MODE_IPREFETCH": (0, 1), "MODE_KNC": (0, 1),
    "MODE_LZCNT": (0, 1), "MODE_MPX": (0, 1), "MODE_TZCNT": (0, 1),
    "MODE_UD0_COMPAT": (0, 1), "MODRM_MOD_COMPACT": (0, 1),
    "MODRM_REG": (0, 7), "MODRM_RM": (0, 7), "MVEX_E": (0, 1),
    "OPERAND_SIZE": (0, 2), "PREFIX_GROUP1": (0, 1), "REX_B": (0, 1),
    "REX_W": (0, 1), "VECTOR_LENGTH": (0, 2), "VEX": (0, 16),
    "XOP": (0, 10),
}
FIXED = {
    "MODE_AMD": 0, "MODE_CET": 1, "MODE_CLDEMOTE": 1,
    "MODE_IPREFETCH": 1, "MODE_KNC": 0, "MODE_LZCNT": 1,
    "MODE_MPX": 1, "MODE_TZCNT": 1, "MODE_UD0_COMPAT": 0,
}
FAMILIES = ["LEGACY", "3DNOW", "VEX", "EVEX", "MVEX", "XOP"]
FAMILY_ID = {name: index for index, name in enumerate(FAMILIES)}
MAPS = ["DEFAULT", "0F", "0F38", "0F3A", "XOP8", "XOP9", "XOPA",
        "MAP5", "MAP6", "0F0F"]
MAP_ID = {name: index for index, name in enumerate(MAPS)}
VEX_MAPS = {0: "DEFAULT", 1: "0F", 2: "0F38", 3: "0F3A"}
XOP_MAPS = {8: "XOP8", 9: "XOP9", 10: "XOPA"}
EVEX_MAPS = {1: "0F", 2: "0F38", 3: "0F3A", 5: "MAP5", 6: "MAP6"}
MVEX_MAPS = {0: "DEFAULT", 1: "0F", 2: "0F38", 3: "0F3A"}


class GenerationError(ValueError):
    pass


def fail(message: str) -> None:
    raise GenerationError(message)


def _no_duplicate_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            fail(f"duplicate JSON member {key!r}")
        value[key] = item
    return value


def read_json(path: Path):
    try:
        return json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=_no_duplicate_object,
        )
    except (OSError, json.JSONDecodeError) as error:
        fail(f"{path.name}: {error}")


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8", newline="\n")


def sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1048576), b""):
            digest.update(block)
    return digest.hexdigest()


def load_constraints() -> dict:
    value = read_json(DEFAULT_CONSTRAINTS)
    if value.get("schema") != 1 or value.get("modes") != [32, 64]:
        fail("constraint schema or profiles changed")
    if list(value.get("maps", {})) != ["VEX", "XOP", "EVEX", "MVEX"]:
        fail("constraint map families changed")
    expected_maps = {
        "VEX": VEX_MAPS, "XOP": XOP_MAPS, "EVEX": EVEX_MAPS,
        "MVEX": MVEX_MAPS,
    }
    for name, expected in expected_maps.items():
        if {v: k for k, v in expected.items()} != value["maps"][name]:
            fail(f"{name} map constraints disagree")
    nodes = {item["name"]: item for item in value.get("selector_nodes", [])}
    if sorted(nodes) != sorted(NODES):
        fail("selector constraint set disagrees")
    for name in NODES:
        item = nodes[name]
        if (item.get("minimum"), item.get("maximum")) != DOMAINS[name]:
            fail(f"{name}: selector domain disagrees")
        if item.get("fixed") != FIXED.get(name):
            fail(f"{name}: fixed selector constraint disagrees")
    if value.get("family_modes") != {
        "LEGACY": [32, 64], "3DNOW": [32, 64], "VEX": [32, 64],
        "XOP": [32, 64], "EVEX": [32, 64], "MVEX": [64],
    }:
        fail("encoding family mode constraints disagree")
    if value.get("length") != {"min": 1, "max": 15}:
        fail("length bounds disagree")
    if value.get("operands") != {"min_id": 1, "max_id": 1023,
                                 "max_count": 3}:
        fail("operand bounds disagree")
    if value.get("isa") != {"min_id": 1, "max_id": 255}:
        fail("ISA bounds disagree")
    if value.get("instruction") != {"min_id": 1, "max_id": 65535}:
        fail("instruction bounds disagree")
    return value


def load_registry(
    path: Path, namespace: str, low: int, high: int,
    *, require_transition: bool = True,
) -> dict:
    value = read_json(path)
    if value.get("schema") != 1 or value.get("namespace") != namespace:
        fail(f"{path.name}: namespace/schema mismatch")
    if value.get("reserved", 0) != 0:
        fail(f"{path.name}: reserved identifier must remain zero")
    if not isinstance(value.get("assignments"), list):
        fail(f"{path.name}: assignments is not a list")
    names, identifiers = set(), set()
    for item in value.get("assignments", []):
        name, identifier = item.get("name"), item.get("id")
        if (not isinstance(name, str) or not name
                or not name.isascii() or name.strip() != name):
            fail(f"{path.name}: invalid assignment name")
        if (name in names or identifier in identifiers
                or not isinstance(identifier, int)
                or isinstance(identifier, bool)
                or not low <= identifier <= high):
            fail(f"{path.name}: duplicate/out-of-range assignment")
        if "source" in item and (not isinstance(item["source"], str)
                                 or not item["source"]):
            fail(f"{path.name}: invalid assignment source")
        names.add(name)
        identifiers.add(identifier)
    if require_transition and identifiers and identifiers != set(
            range(1, len(identifiers) + 1)):
        fail(f"{path.name}: assignments must use contiguous identifiers 1..N")
    return value


def load_inputs(rules_path: Path, existing_instructions: Path | None = None):
    rules_hash = sha(rules_path)
    if rules_hash != EXPECTED_RULES_HASH:
        fail(
            f"{rules_path.name}: SHA-256 {rules_hash} does not match "
            f"the pinned portable export {EXPECTED_RULES_HASH}"
        )
    rules = read_rules(rules_path)
    constraints = load_constraints()
    policy_file = read_json(DEFAULT_POLICY)
    if policy_file.get("schema") != 1 or policy_file.get("encoding") != "LEGACY":
        fail("policy must be the schema-1 LEGACY allowlist")
    raw_policy = policy_file.get("mnemonics")
    if not isinstance(raw_policy, list) or any(not isinstance(x, str) for x in raw_policy):
        fail("policy mnemonics must be strings")
    if any(not name or name != name.strip() or not name.isascii()
           for name in raw_policy):
        fail("policy mnemonics must be trimmed ASCII names")
    if len(set(raw_policy)) != len(raw_policy):
        fail("policy contains duplicate mnemonic names")
    mapping = read_json(DEFAULT_MAPPING)
    if mapping.get("schema") != 1 or mapping.get("namespace") != "instruction":
        fail("instruction mapping schema mismatch")
    valias = mapping.get("aliases", {})
    if not isinstance(valias, dict):
        fail("instruction alias table mismatch")
    def canonical(name: str) -> str:
        return valias.get(name, name)
    # Alias targets must themselves be canonical.
    for alias, target in valias.items():
        if alias != target and target in valias:
            fail(f"non-canonical alias target {target}")
    policy = {canonical(name) for name in raw_policy}
    if len(policy) != len(raw_policy):
        fail("policy aliases collapse distinct policy entries")
    isa_registry = load_registry(DEFAULT_ISA, "isa", 1, 255)
    isa_names = [item["name"] for item in isa_registry["assignments"]]
    reference_isa = sorted({rules.definition_for(p).isa_set for p in rules.paths})
    if sorted(isa_names) != reference_isa:
        fail("ISA registry is not the exact sorted reference set")
    defs_for_policy = {}
    raw_definitions = set()
    for path in rules.paths:
        if path.family != "LEGACY":
            continue
        definition = rules.definition_for(path)
        raw_definitions.add(definition.mnemonic)
        name = canonical(definition.mnemonic)
        if name in policy:
            defs_for_policy[name] = definition
    if len(defs_for_policy) != len(policy):
        fail("policy mnemonics are not all present in legacy paths")
    unknown = sorted(set(raw_policy) - raw_definitions)
    if unknown:
        fail(f"policy contains unknown Zydis mnemonics: {unknown[:8]}")
    # Mapping records source IDs and remains append-only.  Validate all entries.
    assigned = {}
    assigned_ids = set()
    for item in mapping.get("assignments", []):
        name, identifier = item.get("name"), item.get("id")
        if (not isinstance(name, str) or name in assigned
                or identifier in assigned_ids
                or not isinstance(identifier, int)
                or isinstance(identifier, bool)
                or not 1 <= identifier <= 65535):
            fail("instruction mapping has an invalid or duplicate assignment")
        assigned[name] = identifier
        assigned_ids.add(identifier)
    if len(assigned) != len(mapping.get("assignments", [])):
        fail("instruction mapping is malformed")

    # Stable instruction IDs are seeded from the public mapping. Existing
    # generated assignments preserve both the public seeds and any private
    # identifiers allocated by earlier reviews.
    public = {
        item["name"]: item["id"] for item in mapping["assignments"]
    }
    source = []
    if existing_instructions is not None:
        source = [
            dict(item) for item in load_registry(
                existing_instructions, "instruction", 1, 65535,
                require_transition=False,
            )["assignments"]
        ]
    by_name = {item["name"]: item for item in source}
    by_id = {item["id"]: item for item in source}
    for name, identifier in sorted(public.items(), key=lambda item: item[1]):
        old = by_name.get(name)
        if old is not None:
            if old["id"] != identifier:
                fail(
                    f"{existing_instructions.name}: public instruction ID for "
                    f"{name} changed ({old['id']!r} != {identifier})"
                )
            continue
        if identifier in by_id:
            fail(
                f"{existing_instructions.name}: public instruction ID "
                f"{identifier} is already assigned to {by_id[identifier]['name']!r}"
            )
        item = {
            "name": name, "id": identifier, "source": "xendiza.OpcodeId",
        }
        source.append(item)
        by_name[name] = item
        by_id[identifier] = item

    taken_names = {item["name"] for item in source}
    taken_ids = {item["id"] for item in source}
    next_id = max(taken_ids, default=0) + 1
    # Every definition selected by the exact raw-name policy must have a
    # stable canonical instruction ID, including private mnemonics.
    needed = {canonical(name) for name in raw_policy}
    for name in sorted(needed - taken_names):
        if next_id > 65535:
            fail("instruction registry exhausted its 16-bit public ID space")
        taken_names.add(name)
        taken_ids.add(next_id)
        source.append({"name": name, "id": next_id, "source": "private"})
        next_id += 1
    source.sort(key=lambda item: item["id"])
    if len(source) > 65535 or any(
            not 1 <= item["id"] <= 65535 for item in source):
        fail("instruction registry exceeds its 16-bit public ID space")
    instruction_assignments = source
    return rules, constraints, policy, raw_policy, canonical, isa_registry, instruction_assignments


def map_for(path: DescriptorPath) -> str:
    family, selectors, opcodes = path.family, path.selector_map, path.opcodes
    if family == "3DNOW":
        return "0F0F"
    if family == "LEGACY":
        if len(opcodes) >= 3 and opcodes[:2] == (0x0F, 0x38):
            return "0F38"
        if len(opcodes) >= 3 and opcodes[:2] == (0x0F, 0x3A):
            return "0F3A"
        if len(opcodes) >= 2 and opcodes[0] == 0x0F:
            return "0F"
        return "DEFAULT"
    if family == "VEX":
        value = selectors.get("VEX", 0)
        return VEX_MAPS.get((value - 1) % 4, "BAD") if value else "BAD"
    if family == "XOP":
        value = selectors.get("XOP", 0)
        return XOP_MAPS.get((value - 1) % 3 + 8, "BAD") if value else "BAD"
    if family == "EVEX":
        value = selectors.get("EMVEX", 0)
        return EVEX_MAPS.get((value - 1) % 8, "BAD") if value else "BAD"
    if family == "MVEX":
        value = selectors.get("EMVEX", 0)
        return MVEX_MAPS.get((value - 33) % 4, "BAD") if value >= 33 else "BAD"
    return "BAD"


def page_key(path: DescriptorPath):
    opcodes = path.opcodes
    if path.family == "3DNOW":
        opcodes = opcodes[:2]
    return (PROFILE_MODE[path.profile], FAMILY_ID[path.family],
            MAP_ID[map_for(path)], opcodes)


_OPERAND_SIZE_TABLE = (
    (16, 32, 32, 16, 32, 16, 64, 64),
    (16, 32, 32, 16, 32, 16, 64, 64),
    (16, 16, 32, 32, 32, 32, 64, 64),
    (16, 32, 32, 16, 32, 16, 32, 32),
    (16, 32, 32, 16, 64, 16, 64, 64),
    (16, 32, 32, 16, 64, 64, 64, 64),
    (32, 32, 32, 32, 32, 32, 64, 64),
    (32, 32, 32, 32, 64, 64, 64, 64),
)


def selected_index(path: DescriptorPath, operand_size_map: int) -> int:
    """Return the effective operand-size selector (16/32/64 -> 0/1/2).

    The tree selector records prefix/W state, which is not always the width:
    PUSH defaults to 64 bits in long mode despite selector index 1, while
    IN/OUT keep selector index 2 for REX.W even though their width map
    promotes to only 32 bits.
    """
    selectors = path.selector_map
    mode = PROFILE_MODE[path.profile]
    selected = selectors.get("OPERAND_SIZE")
    if selected is None:
        selected = 2 if mode == 64 and selectors.get("REX_W", 0) == 1 else 1
    if mode == 32:
        index = 2 + (1 if selected == 0 else 0)
    elif selected == 2:
        index = 6
    else:
        index = 4 + (1 if selected == 0 else 0)
    return _OPERAND_SIZE_TABLE[operand_size_map][index] >> 5


def operand_key(path: DescriptorPath, operand, operand_size_map: int) -> str:
    bits = operand_width(path, operand, operand_size_map)
    encoding = operand.encoding if operand.encoding not in (None, "None") else "NONE"
    return f"{effective_semantic_type(operand).lower()}:{encoding.lower()}:{bits}"


def measurement_operand_key(
        path: DescriptorPath, operand, operand_size_map: int) -> str:
    """Return a stable symbolic key for the build-only all-full measurement.

    The all-full control deliberately covers forms that the tiered output is
    allowed to leave at ISA-only granularity.  Those forms may lack a semantic
    width (for example an implicit x87 register or a zero-width EVEX memory
    selector).  Width is still part of the symbolic operand identity, so the
    control names the unresolved dimension explicitly instead of guessing a
    width or borrowing it from a witness.
    """
    try:
        return operand_key(path, operand, operand_size_map)
    except GenerationError:
        try:
            semantic = effective_semantic_type(operand).lower()
        except GenerationError:
            semantic = str(operand.semantic_type).lower()
        encoding = (
            operand.encoding
            if operand.encoding not in (None, "None")
            else "NONE"
        ).lower()
        selected = selected_index(path, operand_size_map)
        encoded = operand.sizes[min(selected, 2)]
        implicit = operand.implicit or {}
        implicit_value = str(implicit.get("value", "")).lower()
        return (
            f"{semantic}:{encoding}:unresolved{encoded}"
            f":address{address_width(path)}:selected{selected}"
            f":implicit{implicit_value}"
        )


def address_width(path: DescriptorPath) -> int:
    value = path.selector_map.get("ADDRESS_SIZE")
    if PROFILE_MODE[path.profile] == 32:
        return 16 if value == 0 else 32
    return 32 if value == 1 else 64


def operand_width(path: DescriptorPath, operand, operand_size_map: int) -> int:
    """Resolve the semantic width of a visible operand in this path.

    The portable size rows use zero for classes whose width is carried by
    their semantic type.  Keeping that width distinct from the encoding
    selector avoids assigning a 32-bit class operand a zero-bit width merely
    because 32 bits is the implicit long-mode width.
    """
    selected = selected_index(path, operand_size_map)
    encoded = operand.sizes[min(selected, 2)]
    if encoded:
        return encoded * 8
    semantic = effective_semantic_type(operand)
    intrinsic = {
        "GPR8": 8,
        "GPR16": 16,
        "GPR32": 32,
        "GPR64": 64,
        "SREG": 16,
        "FPR": 80,
        "TMM": 512,
        "IMPLICIT_IMM1": 8,
    }
    if semantic in intrinsic:
        return intrinsic[semantic]
    if semantic == "GPR16_32_64":
        return (16, 32, 64)[selected]
    if semantic == "GPR16_32_32":
        return (16, 32, 32)[selected]
    if semantic == "GPR32_32_64":
        return (32, 32, 64)[selected]
    if semantic in ("CR", "DR"):
        return 64 if PROFILE_MODE[path.profile] == 64 else 32
    if semantic in ("AGEN", "GPR_ASZ"):
        return address_width(path)
    if semantic == "BND":
        return 128
    fail(
        f"{path.profile}:{path.path_id}: operand "
        f"{semantic}/{operand.encoding} has no selected or semantic width"
    )


_GPR8 = frozenset({
    "AL", "CL", "DL", "BL", "AH", "CH", "DH", "BH",
    "SPL", "BPL", "SIL", "DIL",
    "R8B", "R9B", "R10B", "R11B", "R12B", "R13B", "R14B", "R15B",
})
_GPR16 = frozenset({
    "AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI",
    "R8W", "R9W", "R10W", "R11W", "R12W", "R13W", "R14W", "R15W",
})
_GPR32 = frozenset({
    "EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI",
    "R8D", "R9D", "R10D", "R11D", "R12D", "R13D", "R14D", "R15D",
})
_GPR64 = frozenset({
    "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI",
    "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15",
})
_SEGMENTS = frozenset({"ES", "CS", "SS", "DS", "FS", "GS"})


def effective_semantic_type(operand) -> str:
    """Resolve operands that Zydis makes visible through implicit metadata."""
    semantic = operand.semantic_type
    if semantic == "IMPLICIT_REG":
        implicit = operand.implicit or {}
        kind = implicit.get("type")
        if kind == "STATIC":
            name = str(implicit.get("value", "")).upper()
            if name in _SEGMENTS:
                return "SREG"
            for names, resolved in (
                (_GPR8, "GPR8"), (_GPR16, "GPR16"),
                (_GPR32, "GPR32"), (_GPR64, "GPR64"),
            ):
                if name in names:
                    return resolved
            fail(f"unresolved static implicit register {name!r}")
        if kind == "GPR_OSZ":
            return "GPR16_32_64"
        if kind == "GPR_ASZ":
            return "GPR_ASZ"
        fail(f"unsupported visible implicit register class {kind!r}")
    if semantic == "IMPLICIT_IMM1":
        return "IMM"
    if semantic == "IMPLICIT_MEM":
        return "MEM"
    return semantic


def operand_descriptor(operand) -> dict:
    return {
        "semantic_type": effective_semantic_type(operand),
        "encoding": operand.encoding if operand.encoding not in (None, "None") else "NONE",
        "element_type": operand.element_type,
        "sizes": list(operand.sizes),
        "visibility": operand.visibility,
        "action": operand.action,
    }


_REGISTER_CLASSES = {
    "GPR": 1,
    "GPR8": 1, "GPR16": 1, "GPR32": 1, "GPR64": 1,
    "GPR16_32_64": 1, "GPR16_32_32": 1, "GPR32_32_64": 1,
    "GPR_ASZ": 1, "AGEN": 1,
    "XMM": 2, "YMM": 2, "ZMM": 2,
    "TMM": 3,
    "SREG": 4,
    "CR": 5,
    "BND": 6,
    "MASK": 7,
}

def register_class(semantic: str) -> int:
    if semantic in _REGISTER_CLASSES:
        return _REGISTER_CLASSES[semantic]
    # MMX/X87/test registers have no encoding extension bits and an
    # eight-register validity limit, which cannot be changed by a ModR/M
    # register-index mutation.
    return 0


def constraint_semantic_type(operand) -> str:
    """Resolve only the register-file identity used by validation metadata."""
    semantic = operand.semantic_type
    if semantic != "IMPLICIT_REG":
        return semantic
    implicit = operand.implicit or {}
    kind = implicit.get("type")
    if kind == "STATIC":
        name = str(implicit.get("value", "")).upper()
        if name in _SEGMENTS:
            return "SREG"
        for names, resolved in (
            (_GPR8, "GPR8"), (_GPR16, "GPR16"),
            (_GPR32, "GPR32"), (_GPR64, "GPR64"),
        ):
            if name in names:
                return resolved
        return "UNKNOWN"
    if kind in ("GPR_OSZ", "GPR_ASZ"):
        return "GPR"
    return "UNKNOWN"


def register_constraints(definition, operands) -> int:
    """Derive the Zydis register-file checks applicable to this definition.

    Register-file classes and the CS-target rule come from encoded operands.
    Reserved source fields and operand-overlap checks come from explicit
    per-definition metadata in the portable export.
    """
    reg_class = rm_class = nd_class = 0
    cs_target_reg = False
    debug_reg = False
    visible = [operand for operand in operands if operand.visibility != "HIDDEN"]
    for operand in visible:
        semantic = constraint_semantic_type(operand)
        cls = register_class(semantic)
        if operand.encoding == "MODRM_REG":
            reg_class = reg_class or cls
            debug_reg |= semantic == "DR"
        elif operand.encoding == "MODRM_RM":
            if semantic not in ("MEM",) and not semantic.startswith("MEM_"):
                rm_class = rm_class or cls
        elif operand.encoding == "NDSNDD":
            nd_class = nd_class or cls
        if (semantic == "SREG" and operand.encoding == "MODRM_REG"
                and operand.action.startswith("WRITE")):
            cs_target_reg = True

    missing = [
        name for name in (
            "uses_ndsndd", "uses_vsib", "is_gather",
            "no_source_dest_match", "no_source_source_match",
            "mask_policy", "accepts_zero_mask",
        )
        if not hasattr(definition, name)
    ]
    if missing:
        raise GenerationError(
            f"definition={definition.family}:{definition.index} "
            f"mnemonic={definition.mnemonic} is missing validation metadata "
            f"({', '.join(missing)})"
        )
    mask_policy = {
        "NONE": 0, "INVALID": 0, "ALLOWED": 0,
        "REQUIRED": 1, "FORBIDDEN": 2,
    }.get(definition.mask_policy, -1)
    if mask_policy < 0:
        raise GenerationError(
            f"definition={definition.family}:{definition.index} "
            f"has invalid mask policy {definition.mask_policy!r}"
        )
    return (
        reg_class | (rm_class << 3) | (nd_class << 6)
        | (1 << 9 if definition.is_gather else 0)
        | (1 << 10 if definition.no_source_dest_match else 0)
        | (1 << 11 if definition.no_source_source_match else 0)
        | (1 << 12 if cs_target_reg else 0)
        | (1 << 13 if definition.uses_ndsndd else 0)
        | (1 << 14 if definition.uses_vsib else 0)
        | (mask_policy << 15)
        | (1 << 17 if definition.accepts_zero_mask else 0)
        # All three-bit register class values are taken. DR uses ModR/M.reg
        # and forbids extension past DR7 independently of the GPR in r/m.
        | (1 << 18 if debug_reg else 0)
    )


def mvex_masks(rules, constraints):
    # The portable schema-2 export lacks MVEX functionality. Keep one byte
    # per definition in the reviewed constraints, verified against Decoder.c.
    indices = {i for family, i in rules.definitions if family == "MVEX"}
    masks = constraints.get("mvex_sss_masks_hex")
    if (not isinstance(masks, str) or not re.fullmatch(r"[0-9a-f]+", masks)
            or len(masks) != len(indices) * 2 or indices != set(range(len(indices)))):
        fail("incomplete MVEX SSS masks by definition")
    result = bytes.fromhex(masks)
    if 0 in result:
        fail("empty MVEX SSS mask")
    return result


class Model:
    def __init__(self, rules, constraints, policy, raw_policy, canonical,
                 isa_registry, instruction_assignments,
                 operand_assignments=None, max_visible=3,
                 measurement_control=False):
        self.rules = rules
        self.constraints = constraints
        self.policy = policy
        self.raw_policy = raw_policy
        self.raw_policy_set = set(raw_policy)
        self.canonical = canonical
        self.isa_registry = isa_registry
        self.isa_id = {item["name"]: item["id"] for item in isa_registry["assignments"]}
        self.instruction_registry = instruction_assignments
        self.instruction_id = {item["name"]: item["id"] for item in instruction_assignments}
        self.operand_seed = operand_assignments
        self.max_visible = max_visible
        self.measurement_control = measurement_control
        self._operand_key = (
            measurement_operand_key if measurement_control else operand_key
        )
        self.lookup = {}
        self.paths: tuple[DescriptorPath, ...] = ()
        self._build()

    def _expanded_paths(self) -> tuple[DescriptorPath, ...]:
        """Split full recipes on selector values that determine operand widths.

        Decoder paths do not necessarily constrain OPERAND_SIZE or ADDRESS_SIZE,
        because one path can serve several encodings of the same instruction
        (for example, with or without a 0x66 prefix).  Full results carry
        width-specific operand IDs, so emit one rule per legal selector pair.
        ISA-only results do not depend on either width and remain untouched.
        """
        expanded = []
        for path in self.rules.paths:
            if not self.full(path):
                expanded.append(path)
                continue
            mode = PROFILE_MODE[path.profile]
            existing = {}
            for selector in path.selectors:
                if selector.node != "OPCODE":
                    existing.setdefault(selector.node, set()).add(selector.index)
            operand_sizes = sorted(
                existing.get("OPERAND_SIZE", {0, 1} if mode == 32 else {0, 1, 2})
            )
            address_sizes = sorted(
                existing.get("ADDRESS_SIZE", {0, 1} if mode == 32 else {1, 2})
            )
            rex_w = existing.get("REX_W")
            if mode == 64 and rex_w is not None:
                operand_sizes = [
                    value for value in operand_sizes
                    if (value == 2) == (rex_w == {1})
                ]
            seen = set()
            for operand_size in operand_sizes:
                for address_size in address_sizes:
                    state = (operand_size, address_size)
                    if state in seen:
                        continue
                    seen.add(state)
                    selectors = list(path.selectors)
                    add_operand = "OPERAND_SIZE" not in existing
                    add_address = "ADDRESS_SIZE" not in existing
                    if add_operand:
                        selectors.append(Selector("OPERAND_SIZE", operand_size))
                    if add_address:
                        selectors.append(Selector("ADDRESS_SIZE", address_size))
                    suffix = ""
                    if add_operand:
                        suffix += f".o{operand_size}"
                    if add_address:
                        suffix += f".a{address_size}"
                    expanded.append(DescriptorPath(
                        profile=path.profile,
                        path_id=path.path_id + suffix,
                        family=path.family,
                        definition_index=path.definition_index,
                        selectors=tuple(selectors),
                        validity_protected=path.validity_protected,
                        encoding_info_class=path.encoding_info_class,
                        layout=path.layout,
                    ))
        return tuple(expanded)

    def full(self, path: DescriptorPath) -> bool:
        definition = self.rules.definition_for(path)
        return (
            path.family == "LEGACY"
            and definition.mnemonic in self.raw_policy_set
        )

    def visible_operands(self, definition):
        return [
            operand for operand in self.rules.operands_for(definition)
            if operand.visibility != "HIDDEN"
        ]

    def _build(self):
        self.paths = self._expanded_paths()
        # First pass: descriptors, leaves, full recipes and operand keys.
        self.operand_keys = set()
        self.operand_details = {}
        self.recipe_keys = set()
        self.path_recipe = {}
        for path in self.paths:
            definition = self.rules.definition_for(path)
            normalized = self.canonical(definition.mnemonic)
            if not self.full(path):
                continue
            operands = self.visible_operands(definition)
            if len(operands) > self.max_visible:
                fail(
                    f"consumer=descriptor-tables consumer=resolver "
                    f"profile={path.profile} path={path.path_id} "
                    f"definition={path.family}:{path.definition_index} "
                    f"mnemonic={definition.mnemonic}: full recipe has "
                    f"{len(operands)} visible operands; maximum is "
                    f"{self.max_visible}; affected fields: operand_count, "
                    f"operand_ids"
                )
            keys = []
            for operand in operands:
                key = self._operand_key(
                    path, operand, definition.operand_size_map)
                keys.append(key)
                encoding = (
                    operand.encoding
                    if operand.encoding not in (None, "None")
                    else "NONE"
                )
                try:
                    width_bits = operand_width(
                        path, operand, definition.operand_size_map)
                except GenerationError:
                    if not self.measurement_control:
                        raise
                    width_bits = None
                self.operand_details[key] = {
                    "semantic_type": operand.semantic_type,
                    "encoding": encoding,
                    "width_bits": width_bits,
                }
            keys = tuple(keys)
            self.operand_keys.update(keys)
            if normalized not in self.instruction_id:
                fail(f"full mnemonic alias {normalized!r} has no instruction ID")
            recipe_key = (
                self.instruction_id[normalized],
                self.isa_id[definition.isa_set],
                keys,
            )
            self.recipe_keys.add(recipe_key)
            self.path_recipe[(path.profile, path.path_id)] = recipe_key

        if self.operand_seed is not None:
            self.operand_registry = [dict(item) for item in self.operand_seed]
        else:
            self.operand_registry = []
        existing_names = {item["name"] for item in self.operand_registry}
        existing_ids = {item["id"] for item in self.operand_registry}
        next_id = max(existing_ids, default=0) + 1
        for key in sorted(self.operand_keys - existing_names):
            if next_id > 1023 or len(self.operand_registry) >= 1023:
                fail("operand registry exhausted its 10-bit public ID space")
            item = {
                "name": key,
                "id": next_id,
                "source": "zydis-descriptor",
                "reference": dict(self.operand_details[key]),
            }
            self.operand_registry.append(item)
            existing_names.add(key)
            existing_ids.add(next_id)
            next_id += 1
        if len(self.operand_registry) > 1023:
            fail("operand registry exceeds 1023 assignments")
        self.operand_registry.sort(key=lambda item: item["id"])
        self.operand_id = {x["name"]: x["id"] for x in self.operand_registry}
        ordered_recipes = sorted(self.recipe_keys)
        self.recipe_map = {
            key: index for index, key in enumerate(ordered_recipes)
        }
        self.path_recipe = {
            where: self.recipe_map[key]
            for where, key in self.path_recipe.items()
        }
        self.recipes = []
        for index, (instruction, isa, keys) in enumerate(ordered_recipes):
            self.recipes.append({
                "instruction": instruction,
                "isa": isa,
                "operands": [self.operand_id[key] for key in keys],
                "operand_names": list(keys),
            })
        # Deduplicate layouts in encounter order, deterministic by path sort.
        self.layout_map = {}
        self.layouts = []
        for path in self.paths:
            layout = path.layout
            key = json.dumps(layout, sort_keys=True, separators=(",", ":"))
            if key not in self.layout_map:
                flags = ((1 if layout["has_modrm"] else 0)
                         | (2 if layout["force_reg_form"] else 0)
                         | (4 if layout["has_displacement"] else 0)
                         | (8 if layout["has_immediate_0"] else 0)
                         | (16 if layout["has_immediate_1"] else 0))
                disp = tuple(layout["displacement_sizes"])
                imm = tuple(x for row in layout["immediate_sizes"] for x in row)
                self.layout_map[key] = len(self.layouts)
                self.layouts.append((flags, disp, imm))
        # Shared selector sequences: every distinct ordered selector segment
        # is stored once, while a rule references its contiguous pool slice.
        selector_records = []
        selector_offsets = {}
        # Mnemonic equivalence is part of the reference match signature.  A
        # compact integer is sufficient: matching only asks whether two rules
        # name the same source mnemonic, never how that name is spelled.
        self.mnemonic_id = {
            name: index
            for index, name in enumerate(sorted({
                self.rules.definition_for(path).mnemonic
                for path in self.paths
            }), 1)
        }
        self.rules_by_page = defaultdict(list)
        self.rule_records = []
        self.rule_ordinal = {}
        for path in sorted(self.paths, key=lambda p: (p.path_id,)):
            self.rules_by_page[page_key(path)].append(path)
        # Stable rule ordinal is sorted by page tuple then path_id.
        self.rule_order = []
        for key in sorted(self.rules_by_page):
            for path in sorted(self.rules_by_page[key], key=lambda p: p.path_id):
                self.rule_order.append(path)
        sss_masks = mvex_masks(self.rules, self.constraints)
        for ordinal, path in enumerate(self.rule_order):
            self.rule_ordinal[(path.profile, path.path_id)] = ordinal
            candidates = sorted(
                (NODE_ID[q.node], q.index) for q in path.selectors
                if q.node != "OPCODE"
            )
            segment = tuple(candidates)
            selector_offset = selector_offsets.get(segment)
            if selector_offset is None:
                selector_offset = len(selector_records)
                selector_offsets[segment] = selector_offset
                selector_records.extend(segment)
            definition = self.rules.definition_for(path)
            normalized = self.canonical(definition.mnemonic)
            full = self.full(path)
            if full:
                leaf_payload = 0x8000 | self.path_recipe[
                    (path.profile, path.path_id)
                ]
            else:
                leaf_payload = self.isa_id[definition.isa_set]
                if not 0 <= leaf_payload < 0x8000:
                    fail("ISA payload exceeds fifteen bits")
            layout_key = json.dumps(path.layout, sort_keys=True, separators=(",", ":"))
            leaf = (self.layout_map[layout_key], leaf_payload)
            if leaf not in self.lookup:
                self.lookup[leaf] = len(self.lookup)
            fallback = any(
                q.node in ("MANDATORY_PREFIX", "VEX", "XOP") and q.index == 0
                for q in path.selectors
            )
            validation = register_constraints(definition, self.rules.operands_for(definition))
            if path.family == "MVEX":
                # Bits 19..26 flag forbidden SSS values. Other families use zero.
                validation |= (sss_masks[definition.index] ^ 0xFF) << 19
            self.rule_records.append({
                "selector_offset": selector_offset,
                "selector_count": len(segment),
                "leaf": self.lookup[leaf],
                "fallback": fallback,
                "accepts_lock": definition.accepts_lock,
                "protected32": path.validity_protected,
                "suffix": path.opcodes[2] if path.family == "3DNOW" else 0,
                "mnemonic": self.mnemonic_id[definition.mnemonic],
                "validation": validation,
                "operand_size_map": definition.operand_size_map,
                "path": path,
            })
        self.selectors = selector_records
        # Leaf compact index dictionary.
        self.leaves = [None] * len(self.lookup)
        for leaf, index in self.lookup.items():
            self.leaves[index] = leaf

    def path_result(self, path: DescriptorPath, length: int) -> int:
        definition = self.rules.definition_for(path)
        normalized = self.canonical(definition.mnemonic)
        if self.full(path):
            instruction = self.instruction_id[normalized]
            operands = self.visible_operands(definition)
            key = (path.profile, path.path_id)
            if key not in self.path_recipe:
                mode = PROFILE_MODE[path.profile]
                operand_size = selected_index(
                    path, definition.operand_size_map)
                address_size = (
                    0 if address_width(path) == 16
                    else 1 if mode == 32 or address_width(path) == 32
                    else 2
                )
                key = (path.profile,
                       f"{path.path_id}.o{operand_size}.a{address_size}")
            recipe_index = self.path_recipe[key]
            ids = self.recipes[recipe_index]["operands"]
            count = len(operands)
            return (length | (self.isa_id[definition.isa_set] << 8)
                    | (instruction << 16)
                    | sum(identifier << (32 + 10 * i)
                          for i, identifier in enumerate(ids))
                    | (count << 62))
        return length | (self.isa_id[definition.isa_set] << 8)

    def engine(self):
        return DescriptorEngine(self.rules, self.policy)


class MeasurementControlModel(Model):
    """Build-only all-full model used solely for the table-size control.

    Every path is expanded as a full form, including paths that the reviewed
    policy deliberately leaves at ISA-only granularity.  The control is never
    emitted by the generator or linked into the resolver.
    """

    def __init__(self, *args, **kwargs):
        # The reviewed mapping only seeds names reachable by the policy.  The
        # build-only control needs a symbolic name for every form, allocated
        # append-only in sorted order exactly like the tiered registry.
        rules = args[0]
        canonical = args[4]
        instructions = list(args[6])
        names = {item["name"] for item in instructions}
        next_id = max((item["id"] for item in instructions), default=0) + 1
        for name in sorted({
                canonical(rules.definition_for(path).mnemonic)
                for path in rules.paths
        } - names):
            if next_id > 65535:
                fail("measurement instruction registry exhausted its ID space")
            instructions.append({
                "name": name, "id": next_id, "source": "measurement-control",
            })
            next_id += 1
        args = (*args[:6], instructions, *args[7:])
        kwargs["max_visible"] = 5
        kwargs["measurement_control"] = True
        super().__init__(*args, **kwargs)

    def full(self, path: DescriptorPath) -> bool:
        return True


def _legacy_dispatch(pages, roots, edges, actions, fields, branch):
    """Partially evaluate the same decision DAG for single-prefix legacy forms."""
    legacy = {(mode, ops): root for (mode, family, _, ops, _, _), root
              in zip(pages, roots) if family == FAMILY_ID["LEGACY"]}
    records = list(actions)

    def word_for(index, keys, opcode_size, state):
        while index >= branch:
            start = index - branch
            value = keys.get(fields[edges[start]])
            if value is None:  # e.g. a selector on ModR/M.rm
                return 0
            index = edges[start + 1 + value]
        if index < 2:
            return 0
        word, checks, modrm, tail, _ = records[index - 2]
        # All encodable legacy GPR and XMM numbers are valid, including
        # REX.R/B extensions. Constrained registers use the full table.
        if checks >> 6 or (checks & 7) > 2 or (checks >> 3) > 2:
            return 0
        length = opcode_size + (modrm & 1) + tail[state]
        # Reserve space for a prefix, SIB and disp32. Bit 4 requests address
        # decoding and is removed before returning the public word.
        if length + 1 + (5 if modrm == 1 else 0) > 15:
            return 0
        return word | length | (0x10 if modrm == 1 else 0)

    # Row order matches try_legacy. REX.R/X cannot affect the selected word.
    states = [(32, False, 0, 0), (32, True, 0, 0),
              (64, False, 0, 0), (64, False, 0, 1),
              (64, False, 1, 0), (64, False, 1, 1), (64, True, 0, 0)]
    entries, variants, offsets = [], [], {}
    for mode, osz, w, b in states:
        keys = dict(MANDATORY_PREFIX=1 + osz, PREFIX_GROUP1=0, REX_W=w, REX_B=b,
                    OPERAND_SIZE=2 if w else 1 - osz, ADDRESS_SIZE=mode // 32, LOCK=0)
        for slot in range(512):
            ops = (slot,) if slot < 256 else (0x0F, slot - 256)
            root = legacy.get((mode, ops))
            # Prefixes, map escapes and ambiguous vector leads require parse().
            if (not root or ops[0] in LEGACY_PREFIXES
                    or ops[0] in (0x62, 0x8F, 0xC4, 0xC5)
                    or (mode == 64 and 0x40 <= ops[0] <= 0x4F)
                    or ops in ((0x0F,), (0x0F, 0x0F), (0x0F, 0x38), (0x0F, 0x3A))):
                entries.append(0)
                continue
            words = []
            for mod in (1, 0):
                keys["MODRM_MOD_COMPACT"] = mod
                for reg in range(8):
                    keys["MODRM_REG"] = reg
                    words.append(word_for(root, keys, len(ops), (w << 2) | (osz << 1)))
            if len(set(words)) == 1:
                entries.append(words[0])
            else:
                group = tuple(words)
                if group not in offsets:
                    offsets[group] = len(variants)
                    variants.extend(group)
                entries.append((offsets[group] << 8) | 0x80)
    out = []
    for name, values in (("Legacy", entries), ("Variants", variants)):
        out.append(f"inline constexpr uint64_t k{name}[] = {{")
        for start in range(0, len(values), 4):
            out.append("    " + ", ".join(f"0x{v:016X}ULL"
                                          for v in values[start:start+4]) + ",")
        out.append("};")
    return out


def _compile_dispatch(model, pages):
    """Compile selector paths to a shared decision DAG. No rule scans at runtime."""
    # The order also defines the key array in lookup(). ModR/M must come last
    # so a missing byte does not mask unrelated selector mismatches.
    fields = ("PP", "MANDATORY_PREFIX", "PREFIX_GROUP1", "REX_W", "REX_B",
              "OPERAND_SIZE", "ADDRESS_SIZE", "VECTOR_LENGTH", "EVEX_B", "MVEX_E",
              "MODRM_MOD_COMPACT", "MODRM_REG", "MODRM_RM", "LOCK")
    widths = {name: DOMAINS[name][1] + 1 for name in fields if name in DOMAINS}
    widths.update(PP=4, VECTOR_LENGTH=4, LOCK=2)
    # 0 = undefined, 1 = missing ModR/M. Higher terminals refer to actions.
    branch = 0x1000
    actions, nodes, edges, roots = {}, {}, [], []
    suffixes = [0] * 256

    def action(r, alternate=0):
        path = r["path"]
        mode = PROFILE_MODE[path.profile]
        layout, _ = model.leaves[r["leaf"]]
        flags, _, imm = model.layouts[layout]
        tail = []
        for state in range(8):
            asz, osz, w = state & 1, (state >> 1) & 1, state >> 2
            if path.selector_map.get("MANDATORY_PREFIX") == 2:
                osz = 0
            index = (2 if mode == 32 else 4 + 2 * w) + osz
            width = _OPERAND_SIZE_TABLE[r["operand_size_map"]][index] >> 5
            length = ((mode // 8) >> asz) if flags & 4 else 0
            if flags & 8:
                length += imm[width] // 8
            if flags & 16:
                length += imm[3 + width] // 8
            tail.append(length)
        key = (model.path_result(path, 0), r["validation"], flags & 3,
               tuple(tail), alternate)
        return actions.setdefault(key, len(actions) + 2)

    def compile_node(rows):
        if not rows:
            return 0
        field = next((f for f in fields if any(f in s for s, _ in rows)), None)
        if field is None:
            chosen = [set(), set()]
            for _, r in rows:
                chosen[r["fallback"]].add(action(r))
            if any(len(group) > 1 for group in chosen):
                fail(f"ambiguous dispatch leaf: {rows[0][1]['path']}")
            primary, fallback = (next(iter(group), 0) for group in chosen)
            if not primary or not fallback or primary == fallback:
                return primary or fallback
            return action(next(r for _, r in rows if not r["fallback"]), fallback)
        children = []
        for value in range(widths[field]):
            children.append(compile_node([
                ({k: v for k, v in s.items() if k != field}, r)
                for s, r in rows if s.get(field, value) == value
            ]))
        if field.startswith("MODRM_"):
            if any(not r["path"].layout["has_modrm"] for _, r in rows):
                fail(f"mixed ModR/M availability: {rows[0][1]['path']}")
            children.append(1)
        if len(set(children)) == 1:
            return children[0]
        node = (fields.index(field), *children)
        if node not in nodes:
            nodes[node] = branch + len(edges)
            edges.extend(node)
        return nodes[node]

    for mode, family, _, _, start, count in pages:
        rows = []
        for r in model.rule_records[start:start+count]:
            s = r["path"].selector_map
            fixed = dict(FIXED, MODE_COMPACT=int(mode == 32))
            if any(s.pop(k, v) != v for k, v in fixed.items()):
                continue
            if mode == 32 and r["protected32"]:
                fail("protected-mode restriction needs a dispatch selector")
            if s.get("MANDATORY_PREFIX") == 0:
                del s["MANDATORY_PREFIX"]
            if s.get("MANDATORY_PREFIX") == 2 and "OPERAND_SIZE" in s:
                if s["OPERAND_SIZE"] == 0:
                    continue
                s["REX_W"] = int(s.pop("OPERAND_SIZE") == 2)
            for key in ("VEX", "EMVEX", "XOP"):
                value = s.pop(key, 0)
                if value:
                    base, stride = {"VEX": (1, 4), "EVEX": (1, 8),
                                    "MVEX": (33, 4), "XOP": (1, 3)}[FAMILIES[family]]
                    s["PP"] = (value - base) // stride
            if family in (FAMILY_ID["LEGACY"], FAMILY_ID["3DNOW"]) and not r["accepts_lock"]:
                s["LOCK"] = 0
            if family == FAMILY_ID["3DNOW"]:
                # All 3DNow! forms share the same layout and result. The
                # terminal conflict check below enforces this invariant.
                suffixes[r["suffix"]] = 1
            if set(s) - set(fields):
                fail(f"unsupported dispatch selector {s}")
            rows.append((s, r))
        roots.append(compile_node(rows))
    if len(actions) + 2 > branch or len(edges) + branch > 65536:
        fail(f"dispatch index overflow: {len(actions)} actions, {len(edges)} edges")
    out = [f"inline constexpr unsigned kBranch = {branch};",
           "inline constexpr Action kActions[] = {", "    {}, {},"]
    for word, checks, modrm, tail, alternate in actions:
        sizes = ", ".join(map(str, tail))
        out.append(f"    {{ 0x{word:016X}ULL, {checks}, {alternate}, {modrm}, {{ {sizes} }} }},")
    out.append("};")
    # Bytes following ModR/M. Mark every SIB so a missing SIB is reported
    # before testing the final length. Only mod=00 needs the base field.
    address = []
    for addr16 in (False, True):
        for m in range(256):
            mod, rm = m >> 6, m & 7
            sib = not addr16 and rm == 4 and mod != 3
            absolute = rm == (6 if addr16 else 5)
            disp = (2 if addr16 else 4) if mod == 2 or (mod == 0 and absolute) else int(mod == 1)
            address.append(disp + sib + ((0x10 if mod == 0 else 0x20) if sib else 0))
    for name, kind, values in (("Roots", "uint16_t", roots), ("Edges", "uint16_t", edges),
                               ("Suffixes", "uint8_t", suffixes), ("Address", "uint8_t", address)):
        out.append(f"inline constexpr {kind} k{name}[] = {{")
        for start in range(0, len(values), 16):
            out.append("    " + ", ".join(map(str, values[start:start+16])) + ",")
        out.append("};")
    out.extend(_legacy_dispatch(pages, roots, edges, actions, fields, branch))
    return out


def _page_dispatch(pages):
    """Index populated (mode, family, map) banks by their final opcode byte."""
    banks = [0] * (2 * (len(FAMILIES) + 1) * len(MAPS))
    indices = [0] * 256  # shared empty bank for unsupported maps
    for ordinal, (mode, family, mapping, ops, _, _) in enumerate(pages, 1):
        # VEX2 and VEX3 have separate paths even on the same opcode map.
        if family == FAMILY_ID["VEX"] and ops[0] == 0xC5:
            family = len(FAMILIES)
        key = ((mode == 64) * (len(FAMILIES) + 1) + family) * len(MAPS) + mapping
        if not banks[key]:
            banks[key] = len(indices) // 256
            indices.extend([0] * 256)
        slot = banks[key] * 256 + ops[-1]
        if indices[slot]:
            fail(f"ambiguous decoder page index for {mode}, {family}, {mapping}, {ops}")
        indices[slot] = ordinal
    out = []
    for name, kind, values in (("Banks", "uint8_t", banks), ("Indices", "uint16_t", indices)):
        out.append(f"inline constexpr {kind} k{name}[] = {{")
        for start in range(0, len(values), 16):
            out.append("    " + ", ".join(map(str, values[start:start+16])) + ",")
        out.append("};")
    return out


def inc_arrays(model: Model) -> str:
    out = ["// Generated by generate_zydis_descriptors.py. Do not edit.", ""]
    out.append("namespace instruction {")
    for item in model.instruction_registry:
        out.append(f"inline constexpr uint16_t kN{item['name']} = {item['id']}u;")
    out.append("} // namespace instruction")
    out.append("")
    out.append("namespace operand {")
    for item in model.operand_registry:
        symbol = "kN" + "__E__".join(
            part.replace("_", "_u") for part in item["name"].split(":")
        )
        out.append(f"inline constexpr uint16_t {symbol} = {item['id']}u;")
    out.append("} // namespace operand")
    out.append("")
    out.append("namespace isa {")
    for item in model.isa_registry["assignments"]:
        out.append(f"inline constexpr uint8_t kN{item['name']} = {item['id']}u;")
    out.append("} // namespace isa")
    out.append("")
    out.append("#if defined(XENDIZA_ZYDIS_DESCRIPTOR_AUDIT)")
    out.append("inline constexpr Selector kSelectors[] = {")
    for node, value in model.selectors:
        out.append(f"    {{ {node}u, {value}u }},")
    out.append("};")
    out.append("")
    out.append("inline constexpr Layout kLayouts[] = {")
    for flags, disp, imm in model.layouts:
        displacement = ", ".join(f"{x}u" for x in disp)
        cells = ", ".join(f"{x}u" for x in imm)
        out.append(
            f"    {{ {flags}u, {{ {displacement} }}, {{ {cells} }} }},"
        )
    out.append("};")
    out.append("")
    out.append("inline constexpr Leaf kLeaves[] = {")
    for layout, payload in model.leaves:
        out.append(f"    {{ {layout}u, 0x{payload:04x}u }},")
    out.append("};")
    out.append("")
    out.append("inline constexpr Rule kRules[] = {")
    for rule in model.rule_records:
        flags = (
            (1 if rule["fallback"] else 0)
            | (2 if rule["accepts_lock"] else 0)
            | (4 if rule["protected32"] else 0)
            | (rule["operand_size_map"] << 3)
        )
        out.append("    { %du, %du, %du, %du, %du, %du, %du }," % (
            rule["selector_offset"], rule["selector_count"], rule["leaf"],
            flags, rule["suffix"], rule["mnemonic"], rule["validation"]))
    out.append("};")
    out.append("")
    out.append("inline constexpr Recipe kRecipes[] = {")
    instruction_by_id = {
        item["id"]: item["name"] for item in model.instruction_registry
    }
    isa_by_id = {
        item["id"]: item["name"] for item in model.isa_registry["assignments"]
    }
    operand_by_id = {
        item["id"]: item for item in model.operand_registry
    }
    for recipe_index, recipe in enumerate(model.recipes):
        operand_symbols = []
        for identifier in recipe["operands"]:
            name = operand_by_id[identifier]["name"]
            symbol = "kN" + "__E__".join(
                part.replace("_", "_u") for part in name.split(":")
            )
            operand_symbols.append(f"operand::{symbol}")
        while len(operand_symbols) < 3:
            operand_symbols.append("0u")
        instruction_name = instruction_by_id[recipe["instruction"]]
        isa_name = isa_by_id[recipe["isa"]]
        out.append(
            f"    // {recipe_index}: {instruction_name} "
            f"[{', '.join(recipe['operand_names'])}]"
        )
        out.append(
            "    { instruction::kN%s, { %s }, isa::kN%s, %du },"
            % (
                instruction_name,
                ", ".join(operand_symbols),
                isa_name,
                len(recipe["operands"]),
            )
        )
    out.append("};")
    out.append("")
    out.append("inline constexpr Page kPages[] = {")
    # Pages are sorted by their encoded key; rule ranges follow that order.
    pages = []
    cursor = 0
    for key, paths in sorted(model.rules_by_page.items()):
        mode, family, mapping, opcodes = key
        pages.append((mode, family, mapping, opcodes, cursor, len(paths)))
        cursor += len(paths)
    for mode, family, mapping, opcodes, first, count in pages:
        op = list(opcodes) + [0] * (3 - len(opcodes))
        out.append("    { %du, %du, %du, %du, { %du, %du, %du }, %du, %du }," % (
            mode, family, mapping, len(opcodes), op[0], op[1], op[2], first, count))
    out.append("};")
    out.append("")
    out.append("inline constexpr uint16_t kPageCount = %du;" % len(pages))
    out.append("inline constexpr uint16_t kRuleCount = %du;" % len(model.rule_records))
    out.append("#endif")
    out.append(f"inline constexpr unsigned kFamilies = {len(FAMILIES)};")
    out.append(f"inline constexpr unsigned kMaps = {len(MAPS)};")
    out.extend(_page_dispatch(pages))
    out.extend(_compile_dispatch(model, pages))
    out.append("")
    return "\n".join(out) + "\n"


HEADER = r'''// Generated by generate_zydis_descriptors.py. Do not edit.
#ifndef XENDIZA_GENERATED_ZYDIS_DESCRIPTOR_RESOLVER_HPP
#define XENDIZA_GENERATED_ZYDIS_DESCRIPTOR_RESOLVER_HPP

#include <cstddef>
#include <cstdint>
#include <span>

namespace xendiza::zydis_descriptor {

enum class ErrorCode : uint8_t {
    kUnknown = 0xE0,
    kInsufficientBuffer = 0xE1,
    kUndefinedInstruction = 0xE2,
    kUnsupportedProfile = 0xE3,
};

enum class Tier : uint8_t { kIsa = 0, kFull = 1 };

#if defined(XENDIZA_ZYDIS_DESCRIPTOR_AUDIT)
struct Trace {
    uint16_t path_ordinal = 0;
    uint8_t match_count = 0;
    uint8_t fallback_pass = 0;
    uint16_t length = 0;
    bool resolved = false;
};
#endif

namespace data {
struct Selector { uint8_t node; uint8_t value; };
struct Layout {
    uint8_t flags;
    uint8_t displacement[3];
    uint8_t immediate[6];
};
struct Leaf { uint16_t layout; uint16_t payload; };
struct Rule {
    uint16_t selector_offset;
    uint8_t selector_count;
    uint16_t leaf;
    uint8_t flags;
    uint8_t suffix;
    uint16_t mnemonic;
    uint32_t validation;
};
struct Recipe { uint16_t instruction; uint16_t operands[3]; uint8_t isa; uint8_t operand_count; };
struct Action {
    uint64_t word;
    uint32_t validation;
    uint16_t alternate;
    uint8_t modrm;
    uint8_t tail[8];
};
struct Page {
    uint8_t mode;
    uint8_t family;
    uint8_t map;
    uint8_t opcode_count;
    uint8_t opcode[3];
    uint16_t rule_first;
    uint16_t rule_count;
};
#include "descriptor_tables.inc"
} // namespace data

inline constexpr uint64_t error_word(ErrorCode code) noexcept {
    return uint64_t(static_cast<uint8_t>(code)) << 8;
}

inline constexpr uint8_t length(uint64_t word) noexcept {
    return static_cast<uint8_t>(word & 0xFFu);
}
inline constexpr uint16_t isa_or_error(uint64_t word) noexcept {
    return static_cast<uint16_t>((word >> 8) & 0xFFu);
}
inline constexpr uint16_t instruction(uint64_t word) noexcept {
    return static_cast<uint16_t>((word >> 16) & 0xFFFFu);
}
inline constexpr uint8_t operand_count(uint64_t word) noexcept {
    return static_cast<uint8_t>((word >> 62) & 3u);
}
inline constexpr uint16_t operand_id(uint64_t word, uint8_t index) noexcept {
    if (index >= operand_count(word) || index >= 3) return 0u;
    return static_cast<uint16_t>((word >> (32u + 10u * index)) & 0x3FFu);
}
inline constexpr bool full_tier(uint64_t word) noexcept {
    return instruction(word) != 0;
}
inline constexpr const char* error_name(ErrorCode code) noexcept {
    switch (code) {
    case ErrorCode::kUnknown: return "UNKNOWN_ERROR";
    case ErrorCode::kInsufficientBuffer: return "INSUFFICIENT_BUFFER";
    case ErrorCode::kUndefinedInstruction: return "UNDEFINED_INSTRUCTION";
    case ErrorCode::kUnsupportedProfile: return "UNSUPPORTED_PROFILE";
    }
    return "UNKNOWN_ERROR";
}
inline constexpr const char* error_name(uint64_t word) noexcept {
    return error_name(static_cast<ErrorCode>(isa_or_error(word)));
}

namespace detail {
enum Encoding : uint8_t { kLegacy, k3DNow, kVex, kEvex, kMvex, kXop };
enum ParseStatus : uint8_t { kParseOk, kParseUndefined, kParseInsufficient };
struct Decoded {
    uint8_t mode;
    uint8_t encoding;
    uint8_t map;
    uint8_t opcodes[3];
    uint8_t opcode_count;
    uint8_t prefix_len;
    uint8_t modrm_offset;
    uint8_t modrm;
    uint8_t has_modrm;
    uint8_t rex_w, rex_b, rex;
    uint8_t vec_r, vec_x, vec_r2, vec_v2, vvvv;
    uint8_t evex_mask, evex_z;
    uint8_t mandatory, prefix_group1;
    uint8_t has_osz, has_asz;
    uint8_t vex_index, xop_index, emvex_index, pp;
    uint8_t vector_length, evex_b, mvex_e, mvex_sss;
    uint8_t have_modrm_byte;
    uint8_t has_lock;
};

inline ParseStatus require_bytes(std::size_t size, std::size_t offset,
                                  std::size_t width) noexcept {
    if (offset + width > 15u) return kParseUndefined;
    if (offset + width > size) return kParseInsufficient;
    return kParseOk;
}

inline ParseStatus parse(const uint8_t* bytes, std::size_t size, uint8_t mode,
                         Decoded& d) noexcept {
    if (mode != 32 && mode != 64) return kParseUndefined;
    d = Decoded{}; d.mode = mode; d.mandatory = 1; d.modrm_offset = 0; d.modrm = 0;
    d.prefix_len = 0;
    if (size == 0) return kParseInsufficient;
    std::size_t index = 0;
    uint8_t rex = 0; bool have_rex = false;
    while (index < size) {
        if (index >= 15u) return kParseUndefined;
        const uint8_t b = bytes[index];
        if (b == 0xF0) { d.has_lock = 1; }
        else if (b == 0xF2 || b == 0xF3) { d.prefix_group1 = 1; d.mandatory = b == 0xF3 ? 3 : 4; }
        else if (b == 0x66) { d.has_osz = 1; if (d.mandatory == 1) d.mandatory = 2; }
        else if (b == 0x67) { d.has_asz = 1; }
        else if (b == 0x26 || b == 0x2E || b == 0x36 || b == 0x3E ||
                 b == 0x64 || b == 0x65) { }
        else if (mode == 64 && b >= 0x40 && b <= 0x4F) {
            rex = b; have_rex = true; ++index; continue;
        }
        else break;
        // A following legacy prefix cancels REX, but both bytes count.
        have_rex = false;
        ++index;
    }
    d.prefix_len = static_cast<uint8_t>(index);
    if (index >= 15u) return kParseUndefined;
    if (index >= size) return kParseInsufficient;
    d.rex = have_rex ? rex : 0;
    const uint8_t first = bytes[index];
    const uint8_t following =
        (index + 1 < size && index + 1 < 15u) ? bytes[index + 1] : 0;
    const bool no_extension_prefix =
        !have_rex && d.mandatory == 1 && d.prefix_group1 == 0 && !d.has_lock;
    const bool vector_candidate = ((following & 0xF0u) >= 0xC0u || mode == 64) && no_extension_prefix;
    if (first == 0xC4 || first == 0xC5) {
        if (!vector_candidate) { /* fall through below as legacy */ }
        else if (first == 0xC5) {
            const ParseStatus required = require_bytes(size, index + 1, 2);
            if (required != kParseOk) return required;
            const uint8_t p1 = bytes[index + 1];
            const uint8_t mm = 1, pp = p1 & 3u;
            const uint8_t w = 0, length = (p1 >> 2) & 1u;
            d.encoding = kVex; d.map = mm; d.opcodes[0] = first; d.opcodes[1] = bytes[index + 2]; d.opcode_count = 2;
            d.prefix_len = 2; d.modrm_offset = static_cast<uint8_t>(index + 3);
            d.rex_w = w; d.rex_b = 0; d.vex_index = static_cast<uint8_t>(1 + (pp << 2) + 1);
            d.vec_r = 1u - ((p1 >> 7) & 1u);
            d.vvvv = static_cast<uint8_t>((~(p1 >> 3)) & 0xFu);
            d.pp = pp; d.vector_length = length; return kParseOk;
        } else {
            const ParseStatus required = require_bytes(size, index + 1, 2);
            if (required != kParseOk) return required;
            const uint8_t p1 = bytes[index + 1], p2 = bytes[index + 2];
            const uint8_t mm = p1 & 0x1Fu, pp = p2 & 3u;
            if (mm > 3) return kParseUndefined;
            const ParseStatus opcode_required = require_bytes(size, index + 3, 1);
            if (opcode_required != kParseOk) return opcode_required;
            const uint8_t w = (p2 >> 7) & 1u, length = (p2 >> 2) & 1u;
            d.encoding = kVex; d.map = mm; d.opcodes[0] = first; d.opcodes[1] = bytes[index + 3]; d.opcode_count = 2;
            d.prefix_len = 3; d.modrm_offset = static_cast<uint8_t>(index + 4);
            d.rex_w = w; d.rex_b = 1 - ((p1 >> 5) & 1u);
            d.vec_r = 1u - ((p1 >> 7) & 1u);
            d.vec_x = 1u - ((p1 >> 6) & 1u);
            d.vvvv = static_cast<uint8_t>((~(p2 >> 3)) & 0xFu);
            d.vex_index = static_cast<uint8_t>(mm + (pp << 2) + 1);
            d.pp = pp; d.vector_length = length; return kParseOk;
        }
    } else if (first == 0x62 && vector_candidate) {
        const ParseStatus required = require_bytes(size, index + 1, 3);
        if (required != kParseOk) return required;
        const uint8_t p1 = bytes[index + 1], p2 = bytes[index + 2], p3 = bytes[index + 3];
        const uint8_t pp = p2 & 3u, w = (p2 >> 7) & 1u;
        if ((p2 >> 2) & 1u) {
            const uint8_t mm = p1 & 7u;
            if (!(mm == 1 || mm == 2 || mm == 3 || mm == 5 || mm == 6)) return kParseUndefined;
            if ((p1 >> 3) & 1u) return kParseUndefined;
            const uint8_t length = (p3 >> 5) & 3u, b = (p3 >> 4) & 1u;
            const uint8_t aaa = p3 & 7u, z = (p3 >> 7) & 1u;
            const bool v2 = ((p3 >> 3) & 1u) == 0;
            if (z && aaa == 0) return kParseUndefined;
            if (mode == 32 && v2) return kParseUndefined;
            if (!b && length == 3) return kParseUndefined;
            const ParseStatus opcode_required = require_bytes(size, index + 4, 1);
            if (opcode_required != kParseOk) return opcode_required;
            d.encoding = kEvex; d.map = mm <= 3 ? mm : static_cast<uint8_t>(mm + 2);
            d.opcodes[0] = first; d.opcodes[1] = bytes[index + 4]; d.opcode_count = 2;
            d.prefix_len = 4; d.modrm_offset = static_cast<uint8_t>(index + 5);
            d.rex_w = w; d.rex_b = 1 - ((p1 >> 5) & 1u);
            d.vec_r = 1u - ((p1 >> 7) & 1u);
            d.vec_x = 1u - ((p1 >> 6) & 1u);
            d.vec_r2 = 1u - ((p1 >> 4) & 1u);
            d.vvvv = static_cast<uint8_t>((~(p2 >> 3)) & 0xFu);
            d.vec_v2 = 1u - ((p3 >> 3) & 1u);
            d.evex_mask = aaa; d.evex_z = z;
            d.emvex_index = static_cast<uint8_t>(mm + (pp << 3) + 1);
            d.pp = pp; d.vector_length = length; d.evex_b = b; return kParseOk;
        }
        if (mode != 64 || (p1 & 0xFu) > 3) return kParseUndefined;
        const ParseStatus opcode_required = require_bytes(size, index + 4, 1);
        if (opcode_required != kParseOk) return opcode_required;
        const uint8_t mm = p1 & 0xFu;
        d.encoding = kMvex; d.map = mm; d.opcodes[0] = first; d.opcodes[1] = bytes[index + 4]; d.opcode_count = 2;
        d.prefix_len = 4; d.modrm_offset = static_cast<uint8_t>(index + 5);
        d.rex_w = w; d.rex_b = 1 - ((p1 >> 5) & 1u);
        d.vec_r = 1u - ((p1 >> 7) & 1u);
        d.vec_x = 1u - ((p1 >> 6) & 1u);
        d.vec_r2 = 1u - ((p1 >> 4) & 1u);
        d.vvvv = static_cast<uint8_t>((~(p2 >> 3)) & 0xFu);
        d.vec_v2 = 1u - ((p3 >> 3) & 1u);
        d.evex_mask = static_cast<uint8_t>(p3 & 7u);
        d.evex_z = 0;
        d.emvex_index = static_cast<uint8_t>(mm + (pp << 2) + 33);
        d.mvex_sss = (p3 >> 4) & 7u;
        d.pp = pp; d.vector_length = 2; d.mvex_e = (p3 >> 7) & 1u; return kParseOk;
    } else if (first == 0x8F && (following & 0x1Fu) >= 8) {
        if (!no_extension_prefix) return kParseUndefined;
        const ParseStatus required = require_bytes(size, index + 1, 2);
        if (required != kParseOk) return required;
        const uint8_t p1 = bytes[index + 1], p2 = bytes[index + 2];
        const uint8_t mm = p1 & 0x1Fu, pp = p2 & 3u;
        if (mm < 8 || mm > 10) return kParseUndefined;
        const ParseStatus opcode_required = require_bytes(size, index + 3, 1);
        if (opcode_required != kParseOk) return opcode_required;
        d.encoding = kXop; d.map = static_cast<uint8_t>(mm - 4);
        d.opcodes[0] = first; d.opcodes[1] = bytes[index + 3]; d.opcode_count = 2;
        d.prefix_len = 3; d.modrm_offset = static_cast<uint8_t>(index + 4);
        d.rex_w = (p2 >> 7) & 1u; d.rex_b = 1 - ((p1 >> 5) & 1u);
        d.vec_r = 1u - ((p1 >> 7) & 1u);
        d.vec_x = 1u - ((p1 >> 6) & 1u);
        d.vvvv = static_cast<uint8_t>((~(p2 >> 3)) & 0xFu);
        d.xop_index = static_cast<uint8_t>((mm - 8) + pp * 3 + 1);
        d.pp = pp; d.vector_length = (p2 >> 2) & 1u; return kParseOk;
    }
    const uint8_t rex_w = mode == 64 && have_rex ? ((rex >> 3) & 1u) : 0;
    const uint8_t rex_b = mode == 64 && have_rex ? (rex & 1u) : 0;
    d.rex_w = rex_w; d.rex_b = rex_b;
    if (mode == 64 && have_rex) {
        d.vec_r = (rex >> 2) & 1u;
        d.vec_x = (rex >> 1) & 1u;
    }
    if (first == 0x0F) {
        const ParseStatus required = require_bytes(size, index + 1, 1);
        if (required != kParseOk) return required;
        const uint8_t second = bytes[index + 1];
        if (second == 0x0F) {
            d.encoding = k3DNow; d.map = 9; d.opcodes[0] = 0x0F; d.opcodes[1] = 0x0F;
            d.opcode_count = 2; d.modrm_offset = static_cast<uint8_t>(index + 2); return kParseOk;
        }
        if (second == 0x38 || second == 0x3A) {
            const ParseStatus opcode_required = require_bytes(size, index + 2, 1);
            if (opcode_required != kParseOk) return opcode_required;
            d.encoding = kLegacy; d.map = second == 0x38 ? 2 : 3;
            d.opcodes[0] = 0x0F; d.opcodes[1] = second; d.opcodes[2] = bytes[index + 2];
            d.opcode_count = 3; d.modrm_offset = static_cast<uint8_t>(index + 3); return kParseOk;
        }
        d.encoding = kLegacy; d.map = 1; d.opcodes[0] = 0x0F; d.opcodes[1] = second;
        d.opcode_count = 2; d.modrm_offset = static_cast<uint8_t>(index + 2); return kParseOk;
    }
    d.encoding = kLegacy; d.map = 0; d.opcodes[0] = first; d.opcode_count = 1;
    d.modrm_offset = static_cast<uint8_t>(index + 1); return kParseOk;
}

#if defined(XENDIZA_ZYDIS_DESCRIPTOR_AUDIT)
inline bool need(const uint8_t* bytes, std::size_t size, std::size_t offset,
                 std::size_t width, uint64_t& result) noexcept {
    if (offset + width > 15u || offset + width > size) return false;
    result = 0;
    for (std::size_t i = 0; i < width; ++i) result |= uint64_t(bytes[offset + i]) << (8 * i);
    return true;
}

inline bool consumes_legacy_66(const data::Rule& rule) noexcept {
    for (uint8_t i = 0; i < rule.selector_count; ++i) {
        const data::Selector& s = data::kSelectors[rule.selector_offset + i];
        if (s.node == 3 && s.value == 2) return true;
    }
    return false;
}

// The decoder tree branches on the prefix/W state, not on the effective
// operand width.  In long mode REX.W selects index 2 even when the
// instruction's width map ignores the promotion (for example IN/OUT).
inline unsigned operand_size_selector(const Decoded& d, const data::Rule& rule) noexcept {
    if (d.mode == 64 && d.rex_w) return 2;
    return d.has_osz && !consumes_legacy_66(rule) ? 0 : 1;
}

inline unsigned operand_size_index(const Decoded& d, const data::Rule& rule) noexcept {
    static constexpr uint8_t width_map[8][8] = {
        {16, 32, 32, 16, 32, 16, 64, 64},
        {16, 32, 32, 16, 32, 16, 64, 64},
        {16, 16, 32, 32, 32, 32, 64, 64},
        {16, 32, 32, 16, 32, 16, 32, 32},
        {16, 32, 32, 16, 64, 16, 64, 64},
        {16, 32, 32, 16, 64, 64, 64, 64},
        {32, 32, 32, 32, 32, 32, 64, 64},
        {32, 32, 32, 32, 64, 64, 64, 64},
    };
    const bool consumed_66 = consumes_legacy_66(rule);
    const unsigned has_osz = d.has_osz && !consumed_66 ? 1u : 0u;
    unsigned index = has_osz;
    if (d.mode == 32) {
        index += 2;
    } else {
        index += 4 + (d.rex_w ? 2u : 0u);
    }
    return width_map[(rule.flags >> 3) & 7u][index] >> 5;
}

inline int selector_value(const Decoded& d, uint8_t node, const data::Rule& rule) noexcept {
    switch (node) {
    case 0: return (d.mode == 32 ? (d.has_asz ? 0 : 1) : (d.has_asz ? 1 : 2));
    case 1: return d.emvex_index;
    case 2: return d.evex_b;
    case 3: return d.mandatory;
    case 4: return 0;
    case 5: return 1;
    case 6: return 1;
    case 7: return d.mode == 64 ? 0 : 1;
    case 8: return 1;
    case 9: return 0;
    case 10: return 1;
    case 11: return 1;
    case 12: return 1;
    case 13: return 0;
    case 14: return d.have_modrm_byte ? ((d.modrm & 0xC0u) == 0xC0u ? 0 : 1) : -1;
    case 15: return d.have_modrm_byte ? ((d.modrm >> 3) & 7u) : -1;
    case 16: return d.have_modrm_byte ? (d.modrm & 7u) : -1;
    case 17: return d.mvex_e;
    // A path that explicitly consumes 0x66 as MANDATORY_PREFIX does not also
    // treat it as an operand-size override (Zydis NOP/prefix-led families).
    // For paths without that selector, 0x66 is a normal width override even
    // though the raw prefix scan records it in the mandatory-prefix slot.
    case 18: return static_cast<int>(operand_size_selector(d, rule));
    case 19: return d.prefix_group1;
    case 20: return d.rex_b;
    case 21: return d.rex_w;
    case 22: return d.vector_length;
    case 23: return d.vex_index;
    case 24: return d.xop_index;
    default: return -1;
    }
}

inline bool selectors_match(const Decoded& d, const data::Rule& rule,
                            bool fallback_pass, bool& missing_modrm) noexcept {
    bool missing = false;
    for (uint8_t i = 0; i < rule.selector_count; ++i) {
        const data::Selector& s = data::kSelectors[rule.selector_offset + i];
        const bool fallback = (s.node == 3 || s.node == 23 || s.node == 24) && s.value == 0;
        if (fallback) {
            if (!fallback_pass) continue;
            continue; // zero selects the fallback branch; it is not a byte value
        }
        const int value = selector_value(d, s.node, rule);
        if (value == -1 && !d.have_modrm_byte && s.node >= 14 && s.node <= 16) {
            missing = true;
            continue;
        }
        if (value != static_cast<int>(s.value)) return false;
    }
    missing_modrm = missing;
    return !missing;
}

#endif
inline uint8_t mask_register(uint8_t cls, bool reg_field, bool mode64) noexcept {
    if (!mode64) return 0xFFu;
    switch (cls) {
    case 1: return reg_field ? 0x1Fu : 0x0Fu; // GPR
    case 2: return 0x1Fu;                      // XMM/YMM/ZMM
    case 3: return reg_field ? 0x1Fu : 0x0Fu; // TMM
    case 4: return 0x07u;                      // segment
    case 5: return 0x0Fu;                      // control
    case 6: return 0x0Fu;                      // bound
    case 7: return reg_field ? 0x1Fu : 0x07u; // mask
    default: return 0xFFu;
    }
}

inline uint8_t available_registers(uint8_t cls, uint8_t mode) noexcept {
    switch (cls) {
    case 1: return mode == 64 ? 16u : 8u;
    case 2: return mode == 64 ? 32u : 8u;
    case 3: return 8u;
    case 4: return 6u;
    case 5: return mode == 64 ? 16u : 8u;
    case 6: return 4u;
    case 7: return 8u;
    default: return 255u;
    }
}

inline bool valid_registers(const uint8_t* bytes, std::size_t size,
                            const Decoded& d, uint32_t validation) noexcept {
    const uint8_t reg_class = validation & 7u;
    const uint8_t rm_class = (validation >> 3) & 7u;
    const uint8_t nd_class = (validation >> 6) & 7u;
    const bool mode64 = d.mode == 64;
    const bool is_reg_form = (d.modrm & 0xC0u) == 0xC0u;
    uint8_t reg_id = static_cast<uint8_t>((d.modrm >> 3) & 7u);
    uint8_t rm_id = static_cast<uint8_t>(d.modrm & 7u);
    uint8_t nd_id = mode64 ? d.vvvv : static_cast<uint8_t>(d.vvvv & 7u);
    if (mode64) {
        reg_id = static_cast<uint8_t>(
            reg_id | (d.vec_r << 3) | (d.vec_r2 << 4));
        rm_id = static_cast<uint8_t>(
            rm_id | (d.rex_b << 3)
            | ((d.encoding == kEvex || d.encoding == kMvex) ? (d.vec_x << 4) : 0));
        nd_id = static_cast<uint8_t>(nd_id | (d.vec_v2 << 4));
    }
    reg_id &= mask_register(reg_class, true, mode64);
    if (is_reg_form) rm_id &= mask_register(rm_class, false, mode64);

    if ((reg_class && reg_id >= available_registers(reg_class, d.mode))
            || (is_reg_form && rm_class && rm_id >= available_registers(rm_class, d.mode))
            || (nd_class && nd_id >= available_registers(nd_class, d.mode))) {
        return false;
    }
    static constexpr uint8_t control_lookup[16] = {
        1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0};
    if (reg_class == 5 && !control_lookup[reg_id]) return false;
    if (is_reg_form && rm_class == 5 && !control_lookup[rm_id]) return false;
    if ((validation & (1u << 12)) != 0 && reg_id == 1u) return false;
    if ((validation & (1u << 18)) && reg_id >= 8) return false;
    if (validation & (1u << (19 + d.mvex_sss))) return false;

    const bool gather = (validation & (1u << 9)) != 0;
    const bool no_source_dest = (validation & (1u << 10)) != 0;
    const bool no_source_source = (validation & (1u << 11)) != 0;
    // V' extends either the NDS/NDD source or the VSIB index.
    const bool has_nd = (validation & (1u << 13)) != 0;
    const bool has_vsib = (validation & (1u << 14)) != 0;
    if (!has_nd && (d.vvvv != 0 || (!has_vsib && d.vec_v2 != 0))) return false;
    const uint8_t mask_policy = (validation >> 15) & 3u;
    if (mask_policy == 1u && d.evex_mask == 0) return false;
    if (mask_policy == 2u && d.evex_mask != 0) return false;
    if (d.evex_z && (validation & (1u << 17)) == 0) return false;
    if (gather) {
        const std::size_t sib_offset = d.modrm_offset + 1;
        if (sib_offset >= size || sib_offset >= 15u) return false;
        const uint8_t sib = bytes[d.modrm_offset + 1];
        uint8_t index_id = static_cast<uint8_t>((sib >> 3) & 7u);
        if (mode64) {
            index_id = static_cast<uint8_t>(
                index_id | (d.vec_x << 3) | (d.vec_v2 << 4));
        }
        // EVEX/MVEX gather-prefetch forms have no destination operand and
        // use an explicit non-register sentinel, just like Zydis does.
        const uint8_t dest_id =
            ((d.encoding == kEvex || d.encoding == kMvex) && reg_class == 0)
                ? 0xF1u : reg_id;
        const uint8_t mask_id = d.encoding == kVex ? nd_id : 0xF0u;
        if (dest_id == index_id || dest_id == mask_id || index_id == mask_id) {
            return false;
        }
    }
    if (no_source_dest) {
        if (reg_id == nd_id || (is_reg_form && reg_id == rm_id)) return false;
    }
    if (no_source_source) {
        if (reg_id == nd_id || (is_reg_form && (reg_id == rm_id || nd_id == rm_id))) {
            return false;
        }
    }
    return true;
}

#if defined(XENDIZA_ZYDIS_DESCRIPTOR_AUDIT)
inline int optional_length(const uint8_t* bytes, std::size_t size, const Decoded& d,
                           const data::Layout& layout, uint8_t& consumed, uint8_t& suffix) noexcept {
    consumed = 0;
    if (!(layout.flags & 1u)) { suffix = d.modrm_offset; return 1; }
    std::size_t start = d.modrm_offset;
    if (start >= 15u) return -1;
    if (start >= size) return 2;
    uint8_t modrm = bytes[start];
    consumed = 1;
    const uint8_t mod = (modrm >> 6) & 3u, rm = modrm & 7u;
    if (layout.flags & 2u) {
        suffix = static_cast<uint8_t>(start + 1);
        return 1;
    }
    if (mod == 3) { suffix = static_cast<uint8_t>(start + 1); return 1; }
    const unsigned address_width = (d.has_asz && d.mode == 32) ? 16
        : (d.mode == 32 || d.has_asz) ? 32 : 64;
    unsigned displacement = 0;
    if (address_width == 16) {
        if (mod == 0 && rm == 6) displacement = 2;
        else if (mod == 1) displacement = 1;
        else if (mod == 2) displacement = 2;
    } else {
        if (mod == 0 && rm == 5) displacement = 4;
        else if (mod == 1) displacement = 1;
        else if (mod == 2) displacement = 4;
        if (rm == 4) {
            if (start + consumed >= 15u) return -1;
            if (start + consumed >= size) return 2;
            const uint8_t sib = bytes[start + consumed];
            consumed += 1;
            const uint8_t base = sib & 7u;
            if (base == 5 && mod == 0) displacement = displacement < 4 ? 4 : displacement;
            else if (base == 5 && mod == 1) displacement = displacement < 1 ? 1 : displacement;
        }
    }
    consumed = static_cast<uint8_t>(consumed + displacement);
    suffix = static_cast<uint8_t>(start + consumed);
    return 1;
}

inline unsigned displacement_size(const Decoded& d, const data::Layout& layout) noexcept {
    if (!(layout.flags & 4u)) return 0;
    if (d.mode == 32) return d.has_asz ? 2u : 4u;
    return d.has_asz ? 4u : 8u;
}

inline unsigned immediate_size(const Decoded& d, const data::Layout& layout,
                               const data::Rule& rule, uint8_t slot) noexcept {
    const unsigned index = operand_size_index(d, rule);
    const unsigned bits = layout.immediate[slot * 3 + index];
    return bits / 8;
}

#endif

inline unsigned find_page(const Decoded& d) noexcept {
    // parse() has already identified map escapes and leaves the 3DNow!
    // suffix for the final lookup. Only VEX has two leads for the same map.
    const unsigned family = d.encoding == kVex && d.opcodes[0] == 0xC5
        ? data::kFamilies : d.encoding;
    const unsigned row = d.mode == 64 ? data::kFamilies + 1 : 0;
    const unsigned bank = data::kBanks[(row + family) * data::kMaps + d.map];
    const unsigned index = data::kIndices[bank * 256 + d.opcodes[d.opcode_count - 1]];
    return index;
}

#if defined(XENDIZA_ZYDIS_DESCRIPTOR_AUDIT)
inline uint64_t audit_rules(const uint8_t* bytes, std::size_t size, const Decoded& d,
                            const data::Page* page, Trace* trace) noexcept {
    bool need_more = false;
    for (uint8_t pass = 0; pass < 2; ++pass) {
        uint8_t matches = 0;
        bool conflict = false;
        uint16_t chosen = 0;
        uint16_t chosen_length = 0;
        uint16_t chosen_isa = 0;
        uint16_t chosen_mnemonic = 0;
        for (uint16_t offset = 0; offset < page->rule_count; ++offset) {
            const uint16_t ordinal = static_cast<uint16_t>(page->rule_first + offset);
            const data::Rule& rule = data::kRules[ordinal];
            const bool is_fallback = (rule.flags & 1u) != 0;
            if (is_fallback != (pass == 1)) continue;
            bool missing_modrm = false;
            if (!selectors_match(d, rule, pass == 1, missing_modrm)) {
                if (missing_modrm && d.modrm_offset < 15u) need_more = true;
                continue;
            }
            if (d.mode == 32 && (rule.flags & 4u) != 0) continue;
            if ((d.encoding == kLegacy || d.encoding == k3DNow)
                    && d.has_lock && (rule.flags & 2u) == 0) continue;
            const data::Leaf& leaf = data::kLeaves[rule.leaf];
            const data::Layout& layout = data::kLayouts[leaf.layout];
            uint8_t consumed = 0, suffix = 0;
            const int optional = optional_length(
                bytes, size, d, layout, consumed, suffix);
            if (optional == 0) continue;
            if (optional == -1) continue;
            if (optional == 2) {
                need_more = true;
                continue;
            }
            unsigned total = static_cast<unsigned>(suffix) + displacement_size(d, layout);
            if (layout.flags & 8u) total += immediate_size(d, layout, rule, 0);
            if (layout.flags & 16u) total += immediate_size(d, layout, rule, 1);
            if (total > 15u) continue;
            if (d.encoding == k3DNow) {
                if (total >= 15u) continue;
                if (total >= size) {
                    need_more = true;
                    continue;
                }
                if (bytes[total] != rule.suffix) continue;
                total += 1;
            }
            if (total > size) {
                need_more = true;
                continue;
            }
            if (!valid_registers(bytes, size, d, rule.validation)) continue;
            ++matches;
            const bool full = (leaf.payload & 0x8000u) != 0;
            const uint16_t rule_isa = full
                ? data::kRecipes[leaf.payload & 0x7FFFu].isa
                : static_cast<uint16_t>(leaf.payload & 0x7FFFu);
            if (matches == 1) {
                chosen = ordinal;
                chosen_length = static_cast<uint16_t>(total);
                chosen_isa = rule_isa;
                chosen_mnemonic = rule.mnemonic;
            } else if (chosen_length != static_cast<uint16_t>(total)
                    || chosen_isa != rule_isa
                    || chosen_mnemonic != rule.mnemonic) {
                conflict = true;
            }
        }
        if (matches > 0) {
            if (conflict) {
#if defined(XENDIZA_ZYDIS_DESCRIPTOR_AUDIT)
                // Error results keep the diagnostic trace empty; callers use
                // Trace only to describe a successfully resolved instruction.
                if (trace) *trace = Trace{};
#endif
                return error_word(ErrorCode::kUndefinedInstruction);
            }
#if defined(XENDIZA_ZYDIS_DESCRIPTOR_AUDIT)
            if (trace) {
                trace->path_ordinal = chosen;
                trace->match_count = matches;
                trace->fallback_pass = pass;
                trace->length = chosen_length;
                trace->resolved = true;
            }
#endif
            const data::Rule& rule = data::kRules[chosen];
            const data::Leaf& leaf = data::kLeaves[rule.leaf];
            if ((leaf.payload & 0x8000u) != 0) {
                const data::Recipe& r = data::kRecipes[leaf.payload & 0x7FFFu];
                uint64_t word = chosen_length | (uint64_t(r.isa) << 8)
                    | (uint64_t(r.instruction) << 16);
                for (uint8_t i = 0; i < r.operand_count && i < 3; ++i) {
                    word |= uint64_t(r.operands[i]) << (32u + 10u * i);
                }
                word |= uint64_t(r.operand_count) << 62;
                return word;
            }
            return uint64_t(chosen_length) | (uint64_t(leaf.payload) << 8);
        }
    }
    if (need_more) return error_word(ErrorCode::kInsufficientBuffer);
    return error_word(ErrorCode::kUndefinedInstruction);
}
#endif

inline uint64_t finish(const uint8_t* bytes, std::size_t size, const Decoded& d,
                       const data::Action& action) noexcept {
    constexpr auto invalid = error_word(ErrorCode::kUndefinedInstruction);
    constexpr auto truncated = error_word(ErrorCode::kInsufficientBuffer);
    unsigned total = d.modrm_offset;
    if (action.modrm & 1u) {
        if (total >= 15) return invalid;
        if (!d.have_modrm_byte) return truncated;
        ++total;
        if (!(action.modrm & 2u)) {
            const unsigned address = data::kAddress[
                (d.mode == 32 && d.has_asz ? 256 : 0) + d.modrm];
            if (address & 0x30u) {
                if (total >= 15) return invalid;
                if (total >= size) return truncated;
                if ((address & 0x10u) && (bytes[total] & 7u) == 5) total += 4;
            }
            total += address & 15u;
        }
    }
    total += action.tail[d.has_asz | (d.has_osz << 1) | (d.rex_w << 2)];
    if (total > 15) return invalid;
    if (d.encoding == k3DNow) {
        if (total == 15) return invalid;
        if (total >= size) return truncated;
        if (!data::kSuffixes[bytes[total++]]) return invalid;
    }
    if (total > size) return truncated;
    if (!valid_registers(bytes, size, d, action.validation)) return invalid;
    return action.word | total;
}

inline uint64_t lookup(const uint8_t* bytes, std::size_t size, const Decoded& d,
                       unsigned page) noexcept {
    // Same order as _compile_dispatch.fields. Each node is a key number
    // followed by a dense row of child indices. Shared subtrees are interned.
    const unsigned m = d.modrm;
    const unsigned keys[] = {
        d.pp, d.mandatory, d.prefix_group1, d.rex_w, d.rex_b,
        d.mode == 64 && d.rex_w ? 2u : 1u - d.has_osz,
        (d.mode == 64 ? 2u : 1u) - d.has_asz,
        d.vector_length, d.evex_b, d.mvex_e,
        d.have_modrm_byte ? unsigned(m < 0xC0) : 2u,
        d.have_modrm_byte ? (m >> 3) & 7u : 8u,
        d.have_modrm_byte ? m & 7u : 8u, d.has_lock,
    };
    unsigned index = data::kRoots[page - 1];
    while (index >= data::kBranch) {
        const auto* row = data::kEdges + (index - data::kBranch);
        index = row[1 + keys[row[0]]];
    }
    if (index < 2) {
        return error_word(index && d.modrm_offset < 15
            ? ErrorCode::kInsufficientBuffer : ErrorCode::kUndefinedInstruction);
    }
    const auto& action = data::kActions[index];
    const auto result = finish(bytes, size, d, action);
    if (length(result) || !action.alternate) return result;
    // A mandatory-prefix fallback can still succeed after a failed primary.
    const auto other = finish(bytes, size, d, data::kActions[action.alternate]);
    return length(other) || result != error_word(ErrorCode::kInsufficientBuffer)
        ? other : result;
}

inline uint64_t resolve_impl(const uint8_t* bytes, std::size_t size, uint8_t mode
#if defined(XENDIZA_ZYDIS_DESCRIPTOR_AUDIT)
                             , Trace* trace
#endif
                             ) noexcept {
#if defined(XENDIZA_ZYDIS_DESCRIPTOR_AUDIT)
    if (trace) *trace = Trace{};
#endif
    if (mode != 32 && mode != 64) return error_word(ErrorCode::kUnsupportedProfile);
    if (size == 0) return error_word(ErrorCode::kInsufficientBuffer);
    Decoded d;
    const ParseStatus parsed = parse(bytes, size, mode, d);
    if (parsed == kParseInsufficient) return error_word(ErrorCode::kInsufficientBuffer);
    if (parsed != kParseOk) return error_word(ErrorCode::kUndefinedInstruction);
    if (d.modrm_offset < size && d.modrm_offset < 15u) {
        d.modrm = bytes[d.modrm_offset];
        d.have_modrm_byte = 1;
    }
    const unsigned page = find_page(d);
    if (!page) return error_word(ErrorCode::kUndefinedInstruction);
#if defined(XENDIZA_ZYDIS_DESCRIPTOR_AUDIT)
    if (trace) return audit_rules(bytes, size, d, &data::kPages[page - 1], trace);
#endif
    return lookup(bytes, size, d, page);
}

// Zero requests the full dispatch table, including its error terminals.
inline uint64_t try_legacy(const uint8_t* bytes, std::size_t size, uint8_t mode) noexcept {
    if (!size || (mode != 32 && mode != 64)) return 0;
    unsigned row = mode == 64 ? 2 : 0;
    unsigned opcode = bytes[0];
    unsigned pos = 1;
    if (mode == 64 && (opcode & 0xF0u) == 0x40u) {
        if (pos >= size) return 0;
        row += ((opcode >> 2) & 2u) + (opcode & 1u);
        opcode = bytes[pos++];
    } else if (opcode == 0x66) {
        if (pos >= size) return 0;
        row = mode == 64 ? 6 : 1;
        opcode = bytes[pos++];
    }
    const unsigned prefix = pos - 1;
    if (opcode == 0x0F) {
        if (pos >= size) return 0;
        opcode = 256u + bytes[pos++];
    }
    uint64_t word = data::kLegacy[row * 512 + opcode];
    if (word & 0x80u) {
        if (pos >= size) return 0;
        const unsigned m = bytes[pos];
        word = data::kVariants[(word >> 8) + ((m >> 3) & 7u) + (m >= 0xC0 ? 8 : 0)];
    }
    if (!word) return 0;
    unsigned extra = prefix;
    if (word & 0x10u) {
        if (pos >= size) return 0;
        word -= 0x10u;
        const unsigned address = data::kAddress[bytes[pos]];
        extra += address & 15u;
        if (address & 0x10u) {
            if (++pos >= size) return 0;
            if ((bytes[pos] & 7u) == 5) extra += 4;
        }
    }
    return length(word) + extra <= size ? word + extra : 0;
}
} // namespace detail

#if defined(XENDIZA_ZYDIS_DESCRIPTOR_AUDIT)
inline uint64_t resolve(const uint8_t* bytes, std::size_t size, uint8_t mode,
                        Trace* trace = nullptr) noexcept {
    if (!trace) {
        if (auto word = detail::try_legacy(bytes, size, mode)) return word;
    }
    return detail::resolve_impl(bytes, size, mode, trace);
}
inline uint64_t resolve(std::span<const uint8_t> bytes, uint8_t mode,
                        Trace* trace = nullptr) noexcept {
    return resolve(bytes.data(), bytes.size(), mode, trace);
}
#else
inline uint64_t resolve(const uint8_t* bytes, std::size_t size, uint8_t mode) noexcept {
    if (auto word = detail::try_legacy(bytes, size, mode)) return word;
    return detail::resolve_impl(bytes, size, mode);
}
inline uint64_t resolve(std::span<const uint8_t> bytes, uint8_t mode) noexcept {
    return resolve(bytes.data(), bytes.size(), mode);
}
#endif
} // namespace xendiza::zydis_descriptor

#endif // XENDIZA_GENERATED_ZYDIS_DESCRIPTOR_RESOLVER_HPP
'''


_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _public_operand_name(name) -> str:
    """Map a registry operand name to a portable C/C++ enumerator suffix."""
    if not isinstance(name, str) or not name or not name.isascii():
        fail("operand registry: invalid assignment name")
    suffix = re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_").upper()
    if not _IDENTIFIER.match(suffix):
        fail(f"operand registry: cannot form a C identifier from {name!r}")
    return suffix


def _public_enum_data(document: dict, namespace: str, high: int) -> dict:
    """Validate one registry and return suffix -> value plus alias entries."""
    if document.get("namespace") != namespace:
        fail(f"{namespace}: public declaration namespace mismatch")
    if document.get("reserved", 0) != 0:
        fail(f"{namespace}: reserved identifier must remain zero")
    assignments = document.get("assignments")
    if not isinstance(assignments, list):
        fail(f"{namespace}: assignments is not a list")
    values: dict[str, int] = {}
    names_by_id: dict[int, str] = {}
    for item in assignments:
        name, identifier = item.get("name"), item.get("id")
        if not isinstance(identifier, int) or isinstance(identifier, bool):
            fail(f"{namespace}: non-integer identifier")
        if identifier <= 0 or identifier > high:
            fail(f"{namespace}: identifier {identifier} outside 1..{high}")
        if identifier in names_by_id:
            fail(f"{namespace}: duplicate identifier {identifier}")
        if namespace == "operand":
            public = _public_operand_name(name)
        else:
            public = name
            if not isinstance(public, str) or not _IDENTIFIER.match(public):
                fail(f"{namespace}: invalid C identifier name {name!r}")
        if public in values:
            fail(f"{namespace}: duplicate or colliding public name {public!r}")
        values[public] = identifier
        names_by_id[identifier] = public
    aliases: dict[str, int] = {}
    raw_aliases = document.get("aliases") or {}
    if not isinstance(raw_aliases, dict):
        fail(f"{namespace}: aliases must be an object")
    for alias, target in raw_aliases.items():
        if alias == target:
            continue
        if not isinstance(alias, str) or not _IDENTIFIER.match(alias):
            fail(f"{namespace}: invalid alias name {alias!r}")
        if alias in values or alias in aliases:
            fail(f"{namespace}: alias {alias!r} collides with an assignment")
        if target not in values:
            fail(f"{namespace}: alias {alias!r} names unknown target {target!r}")
        aliases[alias] = values[target]
    return {"values": values, "aliases": aliases, "names_by_id": names_by_id}


def public_header_outputs(model: Model) -> dict[str, bytes]:
    """Emit reviewed registry identifiers as public C and C++ declarations."""
    mapping_doc = read_json(DEFAULT_MAPPING)
    instruction_doc = {
        "schema": 1, "namespace": "instruction", "reserved": 0,
        "assignments": model.instruction_registry,
        "aliases": {name: target for name, target in sorted(
            mapping_doc.get("aliases", {}).items()) if target != name},
    }
    operand_doc = {
        "schema": 1, "namespace": "operand", "reserved": 0,
        "assignments": model.operand_registry,
    }
    isa_doc = read_json(DEFAULT_ISA)
    tables = (
        ("instruction", "InstructionId", "xendiza_instruction_id_t",
         "XENDIZA_INSTRUCTION_", 0xFFFF, instruction_doc),
        ("operand", "Operand", "xendiza_operand_id_t",
         "XENDIZA_OPERAND_", 1023, operand_doc),
        ("isa", "IsaId", "xendiza_isa_id_t",
         "XENDIZA_ISA_", 0xFF, isa_doc),
    )
    validated = []
    for namespace, class_name, ctype, prefix, high, document in tables:
        validated.append((
            namespace, class_name, ctype, prefix,
            _public_enum_data(document, namespace, high),
        ))

    c_lines = [
        "/* Generated by generate_zydis_descriptors.py. Do not edit. */",
        "#ifndef XENDIZA_IDS_H",
        "#define XENDIZA_IDS_H",
        "#include <stdint.h>",
        "#ifdef __cplusplus",
        "extern \"C\" {",
        "#endif",
        "",
    ]
    cpp_lines = [
        "// Generated by generate_zydis_descriptors.py. Do not edit.",
        "#ifndef XENDIZA_IDS_HPP",
        "#define XENDIZA_IDS_HPP",
        "#include <cstdint>",
        "namespace xendiza {",
        "",
    ]
    for namespace, class_name, ctype, prefix, data in validated:
        sentinel_name = "INVALID" if namespace == "operand" else "NONE"
        sentinel_value = 0xFFFF if namespace == "operand" else 0
        c_lines.append(f"typedef enum {ctype} {{")
        cpp_width = "uint8_t" if namespace == "isa" else "uint16_t"
        cpp_lines.append(f"enum class {class_name} : {cpp_width} {{")
        c_lines.append(f"    {prefix}{sentinel_name} = {sentinel_value},")
        cpp_lines.append(f"    {sentinel_name} = {sentinel_value},")
        # Windows SDK defines IN and OUT as annotation macros. Keep numeric
        # IDs and the prefixed C names unchanged in either include order.
        def cpp_name(name):
            return name + "_" if name in ("IN", "OUT") else name

        ordered = sorted(data["values"].items(), key=lambda item: (item[1], item[0]))
        for name, value in ordered:
            c_lines.append(f"    {prefix}{name} = {value},")
            cpp_lines.append(f"    {cpp_name(name)} = {value},")
        for alias, value in sorted(data["aliases"].items()):
            target = data["names_by_id"][value]
            c_lines.append(f"    {prefix}{alias} = {prefix}{target},")
            cpp_lines.append(f"    {cpp_name(alias)} = {cpp_name(target)},")
        c_lines.append(f"}} {ctype};")
        c_lines.append("")
        cpp_lines.append("};")
        cpp_lines.append("")
    c_lines.extend(["#ifdef __cplusplus", "}", "#endif", "#endif /* XENDIZA_IDS_H */", ""])
    cpp_lines.extend(["}", "#endif /* XENDIZA_IDS_HPP */", ""])
    return {
        PUBLIC_C_IDS: "\n".join(c_lines).encode(),
        PUBLIC_CPP_IDS: "\n".join(cpp_lines).encode(),
    }


def public_managed_compare(include_dir: Path,
                           files: dict[str, bytes]) -> list[str]:
    """Return stale or unexpected public declaration paths."""
    changed = []
    for name, data in sorted(files.items()):
        target = include_dir / name
        if not target.is_file() or target.read_bytes() != data:
            changed.append("include/" + name)
    known = {Path(name).name for name in files}
    for name in sorted(PUBLIC_MANAGED_FILES):
        target = include_dir / name
        if target.parent.is_dir():
            for item in target.parent.iterdir():
                if (item.is_file() and item.name not in known
                        and item.name in PUBLIC_MANAGED_FILES):
                    changed.append("include/" + name)
                    break
    return sorted(set(changed))


def build_outputs(model: Model, manifest_path: Path, rules_path: Path,
                  rules_hash: str) -> tuple[dict[str, bytes], list[dict], dict]:
    # Registry files are separate append-only artifacts.  They are generated
    # from the initial policy and validated on subsequent runs by load_registry.
    mapping_doc = read_json(DEFAULT_MAPPING)
    provenance = {
        "schema": 1,
        "generator": "generate_zydis_descriptors.py",
        "generator_version": GENERATOR_VERSION,
        "normalization_version": NORMALIZATION_VERSION,
        "rules": {
            "sha256": rules_hash,
            "records": {
                "definition": len(model.rules.definitions),
                "operand": len(model.rules.operands),
                "path": len(model.rules.paths),
            },
        },
        "reference": {
            "zydis": ZYDIS_REVISION, "zycore": ZYCORE_REVISION,
            "zydis_license": "MIT OR Apache-2.0",
            "zycore_license": "MIT",
        },
        "policy": {
            "raw_mnemonics": len(model.raw_policy),
            "canonical_mnemonics": len(model.policy),
            "encoding": "LEGACY",
            "sha256": sha(DEFAULT_POLICY),
        },
        "constraints_sha256": sha(DEFAULT_CONSTRAINTS),
        "isa_registry_sha256": sha(DEFAULT_ISA),
        "instruction_mapping_sha256": sha(DEFAULT_MAPPING),
        "tables": {
            "selectors": len(model.selectors), "layouts": len(model.layouts),
            "leaves": len(model.leaves), "rules": len(model.rule_records),
            "full_recipes": len(model.recipes), "isa_recipes": sum(
                1 for path in model.rule_order if not model.full(path)),
            "operand_assignments": len(model.operand_registry),
            "pages": len(model.rules_by_page),
        },
        "profile_constraints": {"modes": [32, 64], "max_length": 15},
    }
    instruction_doc = {
        "schema": 1, "namespace": "instruction", "reserved": 0,
        "assignments": model.instruction_registry,
        "aliases": {name: target for name, target in sorted(
            mapping_doc.get("aliases", {}).items()) if target != name},
    }
    operand_doc = {
        "schema": 1, "namespace": "operand", "reserved": 0,
        "assignments": model.operand_registry,
        "constraints": {"max_id": 1023, "max_count": 3},
    }
    regs = {
        "descriptor_instruction_registry.json": instruction_doc,
        "descriptor_operand_registry.json": operand_doc,
        "descriptor_manifest.json": provenance,
    }
    files: dict[str, bytes] = {}
    for name, value in regs.items():
        files[name] = (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode()
    files["descriptor_tables.inc"] = inc_arrays(model).encode()
    files["descriptor_resolver.hpp"] = HEADER.encode()
    # License notices are supplied from the repository's existing audit notice.
    files["LICENSE.txt"] = (
        "This generated snapshot contains only numeric instruction descriptor "
        "data derived from Zydis and Zycore.\n"
        "Zydis: MIT OR Apache-2.0, revision " + ZYDIS_REVISION + "\n"
        "Zycore: MIT, revision " + ZYCORE_REVISION + "\n"
        "See third_party/zydis/LICENSE and test/data/zycore_LICENSE.txt.\n"
    ).encode()
    files["LICENSE-Zydis.txt"] = (ROOT / "third_party/zydis/LICENSE").read_bytes()
    files["LICENSE-Zycore.txt"] = (ROOT / "test/data/zycore_LICENSE.txt").read_bytes()
    files["descriptor_policy.json"] = DEFAULT_POLICY.read_bytes()
    files["descriptor_isa_registry.json"] = DEFAULT_ISA.read_bytes()
    files["descriptor_constraints.json"] = DEFAULT_CONSTRAINTS.read_bytes()
    # Build-only path map; never copied into the published subtree.
    path_map = []
    for ordinal, path in enumerate(model.rule_order):
        path_map.append({"ordinal": ordinal, "profile": path.profile,
                         "path_id": path.path_id})
    # Update public provenance manifest safely, preserving pinned fields.
    manifest = read_json(manifest_path)
    manifest["normalization_version"] = NORMALIZATION_VERSION
    manifest["rule_export"] = {
        "sha256": rules_hash,
        "schema_version": model.rules.header.get("schema_version"),
        "producer": model.rules.header.get("producer"),
        "zydis_revision": ZYDIS_REVISION,
        "zycore_revision": ZYCORE_REVISION,
    }
    manifest["instruction_descriptors"] = {
        "generator_version": GENERATOR_VERSION,
        "normalization_version": NORMALIZATION_VERSION,
        "policy_sha256": sha(DEFAULT_POLICY),
        "tables": provenance["tables"],
    }
    manifest["generated_files"] = {
        name: hashlib.sha256(data).hexdigest()
        for name, data in sorted(files.items()) if name != "descriptor_manifest.json"
    }
    for name, data in sorted(public_header_outputs(model).items()):
        manifest["generated_files"]["include/" + name] = hashlib.sha256(data).hexdigest()
    files["descriptor_manifest.json"] = (
        json.dumps(provenance, indent=2, ensure_ascii=False) + "\n").encode()
    return files, path_map, manifest


def managed_compare(output: Path, files: dict[str, bytes]) -> list[str]:
    changed = []
    for name, data in sorted(files.items()):
        target = output / name
        if not target.exists() or target.read_bytes() != data:
            changed.append(name)
    # Stale generated files count as observed changes and are removed by
    # publication; unrelated user files are never touched.
    known = set(files)
    if output.exists():
        for target in output.iterdir():
            if (target.is_file() and target.name not in known
                    and (target.name in MANAGED_FILES
                         or target.name.startswith("descriptor_"))):
                changed.append(target.name)
    return changed


def policy_difference(previous_path: Path, model: Model) -> dict:
    """Describe policy transitions and every affected decode form.

    The report is build output, not a published snapshot artifact: it can
    name Zydis definition/path identities that are deliberately kept out of
    the production subtree.  Tiering is recomputed from the previous exact
    raw-name set, so aliases never widen or narrow a policy transition.
    """
    if previous_path.exists():
        previous = read_json(previous_path)
        if previous.get("schema") != 1 or previous.get("encoding") != "LEGACY":
            fail(f"{previous_path.name}: previous policy schema changed")
        previous_raw = previous.get("mnemonics")
        if (not isinstance(previous_raw, list)
                or any(not isinstance(name, str) for name in previous_raw)
                or len(set(previous_raw)) != len(previous_raw)):
            fail(f"{previous_path.name}: previous policy is malformed")
        previous_sha = sha(previous_path)
    else:
        previous_raw = []
        previous_sha = None
    before = set(previous_raw)
    after = set(model.raw_policy)
    added = sorted(after - before)
    removed = sorted(before - after)
    changed = sorted(before & after)
    affected = []
    changes = {
        name: "added" for name in added
    } | {
        name: "removed" for name in removed
    }
    def emitted_paths(base: DescriptorPath) -> list[DescriptorPath]:
        """Expand a base decode path to the exact rules changed by tiering."""
        result = []
        for candidate in model.rule_order:
            if (candidate.profile != base.profile
                    or not candidate.path_id.startswith(base.path_id)):
                continue
            tail = candidate.path_id[len(base.path_id):]
            if tail.startswith(".o") and len(tail) >= 3 and tail[2] in "012":
                tail = tail[3:]
            if tail.startswith(".a") and len(tail) >= 3 and tail[2] in "012":
                tail = tail[3:]
            if not tail:
                result.append(candidate)
        return result

    for base_path in model.rules.paths:
        definition = model.rules.definition_for(base_path)
        transition = changes.get(definition.mnemonic)
        if transition is None:
            continue
        was_full = (
            base_path.family == "LEGACY" and definition.mnemonic in before
        )
        is_full = (
            base_path.family == "LEGACY"
            and definition.mnemonic in model.raw_policy_set
        )
        if was_full == is_full:
            continue
        forms = emitted_paths(base_path)
        for path in (forms or [base_path]):
            affected.append({
                "change": transition,
                "mnemonic": definition.mnemonic,
                "canonical_mnemonic": model.canonical(definition.mnemonic),
                "family": base_path.family,
                "definition": f"{base_path.family}:{base_path.definition_index}",
                "definition_index": base_path.definition_index,
                "profile": path.profile,
                "decode_path": base_path.path_id,
                "path": path.path_id,
                "selectors": [
                    {"node": selector.node, "index": selector.index}
                    for selector in path.selectors
                ],
                "consumer": ["descriptor-tables", "resolver"],
                "previous_tier": "full" if was_full else "isa-only",
                "current_tier": "full" if is_full else "isa-only",
                "affected_fields": (
                    ["instruction_id", "operand_ids", "operand_count"]
                    if is_full else ["instruction_id"]
                ),
            })
    return {
        "schema": 1,
        "encoding": "LEGACY",
        "previous_sha256": previous_sha,
        "current_sha256": sha(DEFAULT_POLICY),
        "added_mnemonics": added,
        "removed_mnemonics": removed,
        "changed_mnemonics": changed,
        "affected_forms": affected,
    }


def _managed_name(name: str) -> bool:
    return name in MANAGED_FILES or name.startswith("descriptor_")


def backup_publication(output: Path, manifest: Path, backup_dir: Path):
    """Copy and verify every target before the first mutation."""
    try:
        output.mkdir(parents=True, exist_ok=True)
        backup_dir.mkdir(parents=True, exist_ok=True)
        existing = set()
        for target in sorted(output.iterdir()):
            if target.is_file() and _managed_name(target.name):
                existing.add(target.name)
                source_digest = sha(target)
                destination = backup_dir / target.name
                shutil.copy2(target, destination)
                if sha(destination) != source_digest or sha(target) != source_digest:
                    fail(f"backup verification failed for {target.name}")
        manifest_backup = None
        if manifest.is_file():
            source_digest = sha(manifest)
            manifest_backup = backup_dir / "manifest.backup"
            shutil.copy2(manifest, manifest_backup)
            if (sha(manifest_backup) != source_digest
                    or sha(manifest) != source_digest):
                fail("backup verification failed for manifest")
    except GenerationError:
        raise
    except OSError as error:
        fail(f"backup failed before publication: {error}")
    return existing, manifest_backup


def rollback_publication(output: Path, manifest: Path, backup_dir: Path,
                         changed: set[str], manifest_attempted: bool,
                         manifest_backup: Path | None) -> None:
    """Restore only targets whose replacement/deletion already completed."""
    for name in sorted(changed):
        source = backup_dir / name
        target = output / name
        if source.exists():
            target.write_bytes(source.read_bytes())
        elif target.exists():
            target.unlink()
    if manifest_attempted:
        if manifest_backup is not None:
            manifest.write_bytes(manifest_backup.read_bytes())
        elif manifest.exists():
            manifest.unlink()


def _backup_public_files(include_dir: Path,
                         files: dict[str, bytes],
                         backup_dir: Path) -> set[str]:
    """Copy and verify existing public declarations before any mutation."""
    existing: set[str] = set()
    include_dir.mkdir(parents=True, exist_ok=True)
    for name in sorted(files):
        target = include_dir / name
        if not target.is_file():
            continue
        existing.add(name)
        source_digest = sha(target)
        destination = backup_dir / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        try:
            shutil.copy2(target, destination)
        except OSError as error:
            fail(f"backup failed before public declaration publication: {error}")
        if (not destination.is_file() or sha(destination) != source_digest
                or sha(target) != source_digest):
            fail(f"backup verification failed for public declaration {name}")
    return existing


def _rollback_public_files(include_dir: Path, backup_dir: Path,
                           changed: set[str], existing: set[str]) -> None:
    for name in sorted(changed):
        target = include_dir / name
        if name in existing:
            target.write_bytes((backup_dir / name).read_bytes())
        elif target.exists():
            target.unlink()


def publish_snapshot(stage: Path, output: Path, manifest: Path,
                     files: dict[str, bytes], manifest_doc: dict,
                     backup_dir: Path, *, public_stage: Path | None = None,
                     include_dir: Path | None = None,
                     public_files: dict[str, bytes] | None = None,
                     ) -> tuple[set[str], set[str]]:
    """Publish staged files, rolling back only targets already changed."""
    public_mode = (public_stage is not None or include_dir is not None
                   or public_files is not None)
    if public_mode and not all(item is not None for item in (
            public_stage, include_dir, public_files)):
        fail("public declaration publication requires stage, include dir and files")
    existing, manifest_backup = backup_publication(output, manifest, backup_dir)
    public_existing: set[str] = set()
    if public_mode:
        public_existing = _backup_public_files(
            include_dir, public_files, backup_dir / "include")
    replaced: set[str] = set()
    removed: set[str] = set()
    public_changed: set[str] = set()
    manifest_attempted = False
    try:
        for name in sorted(files):
            os.replace(stage / name, output / name)
            replaced.add(name)
        for name in sorted(existing - set(files)):
            (output / name).unlink()
            removed.add(name)
        if public_mode:
            for name in sorted(public_files):
                target = include_dir / name
                target.parent.mkdir(parents=True, exist_ok=True)
                os.replace(public_stage / name, target)
                public_changed.add(name)
            for name in sorted(PUBLIC_MANAGED_FILES - set(public_files)):
                target = include_dir / name
                if target.is_file():
                    target.unlink()
                    public_changed.add(name)
        manifest_attempted = True
        manifest.write_text(json.dumps(manifest_doc, indent=2) + "\n",
                            encoding="utf-8", newline="\n")
    except Exception:
        rollback_publication(
            output, manifest, backup_dir, replaced | removed,
            manifest_attempted, manifest_backup)
        if public_mode:
            _rollback_public_files(
                include_dir, backup_dir / "include",
                public_changed, public_existing)
        raise
    return replaced, removed


def compile_check(output: Path, build_dir: Path) -> None:
    compiler = shutil.which("clang++") or shutil.which("g++")
    if compiler is None:
        fail("no C++ compiler available for staged compile check")
    c_compiler = shutil.which("clang") or shutil.which("gcc")
    if c_compiler is None:
        fail("no C compiler available for staged public declaration check")
    build_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="descriptor-stage-", dir=build_dir) as td:
        temp = Path(td)
        shutil.copytree(output, temp / "generated")
        include_root = output.parent / "include"
        if include_root.is_dir():
            shutil.copytree(include_root, temp / "include")
            public_check = (
                '#include "include/xendiza/xendiza_ids.hpp"\n'
                'static_assert(static_cast<uint16_t>(xendiza::InstructionId::NONE) == 0, "inst zero");\n'
                'static_assert(xendiza::InstructionId::CMOVNB == xendiza::InstructionId::CMOVAE, "inst alias");\n'
                'static_assert(static_cast<uint16_t>(xendiza::Operand::INVALID) == 0xFFFFu, "operand sentinel");\n'
                'static_assert(static_cast<unsigned>(xendiza::IsaId::NONE) == 0u, "isa zero");\n'
            )
            public_c_check = (
                '#include "include/xendiza/xendiza_ids.h"\n'
                '_Static_assert(XENDIZA_INSTRUCTION_NONE == 0, "inst zero");\n'
                '_Static_assert(XENDIZA_INSTRUCTION_CMOVNB == XENDIZA_INSTRUCTION_CMOVAE, "inst alias");\n'
                '_Static_assert(XENDIZA_OPERAND_INVALID == 0xFFFFu, "operand sentinel");\n'
                '_Static_assert(XENDIZA_ISA_NONE == 0, "isa zero");\n'
                'int main(void) { return 0; }\n'
            )
        else:
            public_check = ''
            public_c_check = ''
        (temp / "check.cpp").write_text(
            '#include "generated/descriptor_resolver.hpp"\n'
            + public_check +
            'using namespace xendiza::zydis_descriptor;\n'
            'static bool rejected(uint64_t w) {\n'
            '    return w == error_word(ErrorCode::kUndefinedInstruction);\n'
            '}\n'
            'int main(){\n'
            '    const unsigned char add32[2] = {0x00, 0xc0};\n'
            '    const unsigned char add64[3] = {0x48, 0x01, 0xc0};\n'
            '    const unsigned char vzero[3] = {0xc5, 0xf8, 0x77};\n'
            '    const unsigned char reserved_vvvv[3] = {0xc5, 0xf0, 0x77};\n'
            '    const unsigned char vmovaps[6] = '
            '{0x62, 0xf1, 0x7c, 0x48, 0x28, 0xc0};\n'
            '    const unsigned char reserved_v2[6] = '
            '{0x62, 0xf1, 0x7c, 0x40, 0x28, 0xc0};\n'
            '    const auto w32 = resolve(add32, 2, 32);\n'
            '    if (length(w32) != 2 || isa_or_error(w32) != data::isa::kNI86 ||\n'
            '        instruction(w32) != data::instruction::kNADD ||\n'
            '        operand_count(w32) != 2) return 1;\n'
            '    const auto w64 = resolve(add64, 3, 64);\n'
            '    if (length(w64) != 3 || isa_or_error(w64) != data::isa::kNI86 ||\n'
            '        instruction(w64) != data::instruction::kNADD ||\n'
            '        operand_count(w64) != 2) return 2;\n'
            '    const auto wvzero = resolve(vzero, 3, 64);\n'
            '    if (length(wvzero) != 3 ||\n'
            '        isa_or_error(wvzero) != data::isa::kNAVX) return 3;\n'
            '    const auto wvmovaps = resolve(vmovaps, 6, 64);\n'
            '    if (length(wvmovaps) != 6 ||\n'
            '        isa_or_error(wvmovaps) != data::isa::kNAVX512F_512) return 4;\n'
            '    if (!rejected(resolve(reserved_vvvv, 3, 64))) return 5;\n'
            '    if (!rejected(resolve(reserved_vvvv, 3, 32))) return 6;\n'
            '    if (!rejected(resolve(reserved_v2, 6, 64))) return 10;\n'
            '    if (resolve(add32, 0, 32) != error_word(\n'
            '        ErrorCode::kInsufficientBuffer)) return 7;\n'
            '    if (resolve(add64, 0, 64) != error_word(\n'
            '        ErrorCode::kInsufficientBuffer)) return 8;\n'
            '    if (resolve(add32, 2, 16) != error_word(\n'
            '        ErrorCode::kUnsupportedProfile)) return 9;\n'
            '    unsigned char long_prefixes[257];\n'
            '    for (auto& byte : long_prefixes) byte = 0x66;\n'
            '    long_prefixes[256] = 0x90;\n'
            '    if (length(resolve(long_prefixes, 257, 64))) return 11;\n'
            '    return 0;\n'
            '}\n', encoding="utf-8")
        executable = temp / ("check.exe" if os.name == "nt" else "check")
        result = subprocess.run(
            [compiler, "-std=c++20", "-I", str(temp), str(temp / "check.cpp"),
             "-o", str(executable)],
            capture_output=True, text=True)
        if result.returncode != 0:
            fail("staged C++ compile failed:\n" + result.stderr[-4000:])
        run = subprocess.run([str(executable)], capture_output=True, text=True)
        if run.returncode != 0:
            fail(
                f"staged C++ smoke test failed with exit code {run.returncode}: "
                + run.stderr
            )
        if public_c_check:
            (temp / "check_c.c").write_text(public_c_check, encoding="utf-8")
            c_exe = temp / ("check_c.exe" if os.name == "nt" else "check_c")
            result = subprocess.run(
                [c_compiler, "-std=c11", "-I", str(temp), str(temp / "check_c.c"),
                 "-o", str(c_exe)],
                capture_output=True, text=True)
            if result.returncode != 0:
                fail("staged public C declaration compile failed:\n"
                     + result.stderr[-4000:])
            run = subprocess.run([str(c_exe)], capture_output=True, text=True)
            if run.returncode != 0:
                fail(f"staged public C check failed with exit code {run.returncode}: "
                     + run.stderr)


def verify_staged_snapshot(stage: Path, args, manifest: dict) -> None:
    """Run the independent audit against the candidate, before touching publication."""
    from zydis_audit import verify_reference

    audit = args.build_dir.resolve() / "zydis-audit"
    suffix = ".exe" if os.name == "nt" else ""
    diff = Path(__file__).resolve().parent
    work = stage.parent
    probe = work / ("descriptor_probe" + suffix)
    candidate = work / "audit-manifest.json"
    compiler = shutil.which("clang++") or shutil.which("g++")
    if not compiler:
        fail("no C++ compiler available for staged verification")
    try:
        source = Path((audit / "source-dir.txt").read_text(encoding="utf-8").strip())
        helpers = Path((audit / "helper-dir.txt").read_text(encoding="utf-8").strip())
        candidate.write_text(json.dumps(manifest), encoding="utf-8")
        verify_reference.verify(source, candidate)
        inventory = audit / "zydis_inventory.csv"
        reference = helpers / ("xendiza_zydis_reference" + suffix)
        trace = helpers / ("xendiza_zydis_trace" + suffix)
        for required in (inventory, reference, trace):
            if not required.is_file():
                fail(f"missing {required}. Build the audit helpers and run audit_zydis.py first")
        command = [
            compiler, "-std=c++20", "-I", str(stage),
            str(diff / "zydis_descriptor_probe.cpp"), "-o", str(probe),
        ]
        subprocess.run(command, check=True)
        verify_command = [
            sys.executable, str(diff / "verify_zydis_descriptors.py"),
            "--rules", str(args.rules), "--output-dir", str(stage),
            "--manifest", str(candidate), "--audit-manifest", str(candidate),
            "--decoder-tables", str(source / "src/Generated/DecoderTables.inc"),
            "--inventory", str(inventory), "--reference", str(reference),
            "--trace", str(trace), "--probe", str(probe),
        ]
        public_include = stage.parent / "include"
        if public_include.is_dir():
            verify_command.extend(["--include-dir", str(public_include)])
        subprocess.run(verify_command, check=True)
    except (OSError, subprocess.CalledProcessError, verify_reference.ReferenceError) as error:
        fail(f"staged descriptor verification failed (audit directory {audit}): {error}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rules", required=True, type=Path)
    parser.add_argument("--build-dir", required=True, type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--include-dir", type=Path, default=None)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    args = parser.parse_args(argv)
    try:
        current_out = args.output_dir
        if args.include_dir is not None:
            current_include = args.include_dir
        elif current_out.resolve() == DEFAULT_OUTPUT.resolve():
            current_include = DEFAULT_INCLUDE
        else:
            current_include = current_out.parent / "include"
        existing_instruction = current_out / "descriptor_instruction_registry.json"
        rules, constraints, policy, raw_policy, canonical, isa, instructions = load_inputs(
            args.rules,
            existing_instruction if existing_instruction.exists() else None,
        )
        existing_operand = current_out / "descriptor_operand_registry.json"
        operand_assignments = None
        if existing_operand.exists():
            operand_assignments = load_registry(
                existing_operand, "operand", 1, 1023
            )["assignments"]
        model = Model(
            rules, constraints, policy, raw_policy, canonical, isa,
            instructions, operand_assignments,
        )
        policy_report = policy_difference(
            current_out / "descriptor_policy.json", model
        )
        files, path_map, manifest = build_outputs(
            model, args.manifest, args.rules, sha(args.rules))
        public_files = public_header_outputs(model)
        # Input instruction/operand registries are append-only.  On first
        # write they bootstrap from the policy; later invocations must match.
        for name, doc in (
            ("descriptor_instruction_registry.json", files["descriptor_instruction_registry.json"]),
            ("descriptor_operand_registry.json", files["descriptor_operand_registry.json"]),
        ):
            existing = current_out / name
            if existing.exists():
                # Compare immutable prefixes, allowing only appended entries.
                old = json.loads(existing.read_text(encoding="utf-8"))
                new = json.loads(doc.decode())
                if old.get("namespace") != new.get("namespace"):
                    fail(f"{name}: namespace changed")
                old_map = {x["name"]: x["id"] for x in old["assignments"]}
                new_map = {x["name"]: x["id"] for x in new["assignments"]}
                for key, value in old_map.items():
                    if new_map.get(key) != value:
                        fail(f"{name}: existing assignment {key!r} changed (append-only)")
                for key, value in new_map.items():
                    if key not in old_map and value <= max(old_map.values(), default=0):
                        fail(f"{name}: appended {key!r} reuses an old identifier")
        if not args.write:
            changed = managed_compare(current_out, files)
            changed.extend(public_managed_compare(current_include, public_files))
            changed_manifest = (
                json.loads(args.manifest.read_text(encoding="utf-8")) if args.manifest.exists() else None
            ) != manifest
            if changed_manifest:
                changed.append(args.manifest.name)
            if (policy_report["added_mnemonics"]
                    or policy_report["removed_mnemonics"]
                    or policy_report["affected_forms"]):
                changed.append("descriptor_policy_diff.json")
            if changed:
                print("descriptor snapshot is stale: " + ", ".join(sorted(changed)))
                return 1
            print("descriptor snapshot is current")
            return 0
        # Verify the staged candidate before replacing any published files.
        args.build_dir.mkdir(parents=True, exist_ok=True)
        path_map_path = args.build_dir / "descriptor_path_map.json"
        path_map_path.write_text(json.dumps(path_map, indent=2) + "\n",
                                 encoding="utf-8", newline="\n")
        with tempfile.TemporaryDirectory(prefix="descriptor-build-", dir=args.build_dir) as td:
            stage = Path(td) / "out"
            stage.mkdir()
            public_stage = Path(td) / "include"
            public_stage.mkdir()
            for name, data in files.items():
                (stage / name).write_bytes(data)
            for name, data in public_files.items():
                target = public_stage / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            compile_check(stage, args.build_dir)
            verify_staged_snapshot(stage, args, manifest)
            current_out.mkdir(parents=True, exist_ok=True)
            backup = Path(td) / "backup"
            replaced, removed = publish_snapshot(
                stage, current_out, args.manifest, files, manifest, backup,
                public_stage=public_stage, include_dir=current_include,
                public_files=public_files)
        print(
            f"generated {len(files)} descriptor files "
            f"({len(replaced)} published, {len(removed)} obsolete removed)"
        )
        write_json(args.build_dir / "descriptor_policy_diff.json", policy_report)
        if policy_report["added_mnemonics"] or policy_report["removed_mnemonics"]:
            print(
                "policy transition: +{} -{} ({} affected forms); see {}".format(
                    len(policy_report["added_mnemonics"]),
                    len(policy_report["removed_mnemonics"]),
                    len(policy_report["affected_forms"]),
                    args.build_dir / "descriptor_policy_diff.json",
                )
            )
        return 0
    except GenerationError as error:
        print(f"descriptor generation failed: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
