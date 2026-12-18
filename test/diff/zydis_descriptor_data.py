"""Portable reader and independent selector/length engine for the Zydis export.

This module deliberately does not import the decode-coverage audit tables.  The
only inputs used to construct a descriptor are the records in the portable JSONL
file selected by the caller.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
from typing import Iterable


class RuleInputError(ValueError):
    """The portable rule file is malformed or cannot describe a result."""


EXPECTED_COUNTS = {
    "definition": 7919,
    "operand": 7947,
    "path": 16901,
}
ZYDIS_REVISION = "a2278f1d254e492f6a6b39f6cb5d1f5d515659dc"
ZYCORE_REVISION = "0b2432ced0884fd152b471d97ecf0258ff4d859f"
PROFILE_IDS = ("legacy32", "long64")
PROFILE_SETTINGS = {
    "legacy32": (
        "ZYDIS_MACHINE_MODE_LEGACY_32",
        "ZYDIS_STACK_WIDTH_32",
    ),
    "long64": (
        "ZYDIS_MACHINE_MODE_LONG_64",
        "ZYDIS_STACK_WIDTH_64",
    ),
}
PROFILE_MODE = {"legacy32": 32, "long64": 64}
SELECTOR_NODES = {
    "ADDRESS_SIZE", "EMVEX", "EVEX_B", "MANDATORY_PREFIX",
    "MODE_AMD", "MODE_CET", "MODE_CLDEMOTE", "MODE_COMPACT",
    "MODE_IPREFETCH", "MODE_KNC", "MODE_LZCNT", "MODE_MPX",
    "MODE_TZCNT", "MODE_UD0_COMPAT", "MODRM_MOD_COMPACT",
    "MODRM_REG", "MODRM_RM", "MVEX_E", "OPERAND_SIZE", "OPCODE",
    "PREFIX_GROUP1", "REX_B", "REX_W", "VECTOR_LENGTH", "VEX", "XOP",
}
ENCODING_FAMILIES = {"LEGACY", "3DNOW", "VEX", "EVEX", "MVEX", "XOP"}
MASK_POLICIES = {"NONE", "INVALID", "ALLOWED", "REQUIRED", "FORBIDDEN"}


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise RuleInputError(message)


def _integer(value, field: str, where: str, low=None, high=None) -> int:
    _expect(
        isinstance(value, int) and not isinstance(value, bool),
        f"{where}: {field} is not an integer",
    )
    if low is not None:
        _expect(value >= low, f"{where}: {field} is below {low}")
    if high is not None:
        _expect(value <= high, f"{where}: {field} is above {high}")
    return value


@dataclass(frozen=True)
class Definition:
    family: str
    index: int
    mnemonic: str
    category: str
    isa_set: str
    isa_ext: str
    operand_reference: int
    operand_count: int
    operand_size_map: int
    address_size_map: int
    accepts_lock: bool
    requires_protected_mode: bool
    no_compat_mode: bool
    uses_ndsndd: bool
    uses_vsib: bool
    is_gather: bool
    no_source_dest_match: bool
    no_source_source_match: bool
    mask_policy: str
    accepts_zero_mask: bool


@dataclass(frozen=True)
class Operand:
    index: int
    visibility: str
    action: str
    semantic_type: str
    sizes: tuple[int, int, int]
    encoding: str | None
    element_type: str
    implicit: dict | None


@dataclass(frozen=True)
class Selector:
    node: str
    index: int
    opcode: int | None = None


@dataclass(frozen=True)
class DescriptorPath:
    profile: str
    path_id: str
    family: str
    definition_index: int
    selectors: tuple[Selector, ...]
    validity_protected: bool
    encoding_info_class: int
    layout: dict

    @property
    def opcodes(self) -> tuple[int, ...]:
        return tuple(s.opcode for s in self.selectors if s.node == "OPCODE")

    @property
    def selector_map(self) -> dict[str, int]:
        result: dict[str, int] = {}
        for selector in self.selectors:
            if selector.node != "OPCODE":
                result[selector.node] = selector.index
        return result


@dataclass(frozen=True)
class RuleSet:
    header: dict
    definitions: dict[tuple[str, int], Definition]
    operands: dict[int, Operand]
    paths: tuple[DescriptorPath, ...]

    def definition_for(self, path: DescriptorPath) -> Definition:
        return self.definitions[(path.family, path.definition_index)]

    def operands_for(self, definition: Definition) -> tuple[Operand, ...]:
        return tuple(
            self.operands[index]
            for index in range(
                definition.operand_reference,
                definition.operand_reference + definition.operand_count,
            )
        )


def _validate_header(header: dict) -> None:
    _expect(header.get("kind") == "header", "first record is not a header")
    _expect(header.get("producer") == "lendiza.rules", "unexpected producer")
    _expect(header.get("schema_version") == 2, "unsupported schema_version")
    _expect(header.get("source_manifest_schema") == 1,
            "unsupported source_manifest_schema")
    _expect(header.get("zydis_revision") == ZYDIS_REVISION,
            "header Zydis revision mismatch")
    _expect(header.get("zycore_revision") == ZYCORE_REVISION,
            "header Zycore revision mismatch")
    _expect(header.get("record_kinds") ==
            ["header", "definition", "operand", "path"],
            "unexpected record kinds")
    profiles = header.get("profiles")
    _expect(isinstance(profiles, dict), "profiles is not an object")
    _expect(tuple(sorted(profiles)) == PROFILE_IDS, "unexpected profile set")
    for profile, expected in PROFILE_SETTINGS.items():
        settings = profiles[profile]
        _expect(isinstance(settings, dict), f"{profile}: invalid settings")
        _expect(
            (settings.get("machine_mode"), settings.get("stack_width")) == expected,
            f"{profile}: profile settings mismatch",
        )
    attribution = header.get("attribution")
    _expect(isinstance(attribution, dict), "attribution is missing")
    _expect(attribution.get("notice"), "attribution notice is missing")
    _expect(attribution.get("zycore") and attribution.get("zydis"),
            "attribution operand is missing")


def _strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RuleInputError(f"duplicate object key {key!r}")
        result[key] = value
    return result


def _require_fields(record: dict, fields: Iterable[str], where: str) -> None:
    for field in fields:
        _expect(field in record, f"{where}: missing required field {field!r}")


def read_rules(path: str | Path, *, check_counts: bool = True) -> RuleSet:
    path = Path(path)
    definitions: dict[tuple[str, int], Definition] = {}
    operands: dict[int, Operand] = {}
    paths: list[DescriptorPath] = []
    header: dict | None = None
    seen_path_ids: set[tuple[str, str]] = set()
    with path.open("r", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            where = f"{path.name}:{line_number}"
            try:
                record = json.loads(line, object_pairs_hook=_strict_object)
            except json.JSONDecodeError as error:
                raise RuleInputError(f"{where}: malformed JSON: {error}") from error
            except RuleInputError as error:
                raise RuleInputError(f"{where}: {error}") from error
            _expect(isinstance(record, dict), f"{where}: record is not an object")
            kind = record.get("kind")
            if line_number == 1:
                _expect(kind == "header", f"{where}: header must be first")
                _validate_header(record)
                header = record
                continue
            if kind == "definition":
                _require_fields(record, (
                    "accepts_lock", "address_size_map", "branch_type",
                    "category", "encoding_family", "exception_class", "index",
                    "isa_ext", "isa_set", "mnemonic", "no_compat_mode",
                    "no_source_dest_match", "no_source_source_match",
                    "operand_count", "operand_reference", "operand_size_map",
                    "packed_length_rule", "requires_protected_mode",
                    "schema_version", "accepts_zero_mask", "is_gather",
                    "mask_policy", "uses_ndsndd", "uses_vsib",
                ), where)
                family = record.get("encoding_family")
                _expect(family in ENCODING_FAMILIES,
                        f"{where}: invalid encoding family {family!r}")
                key = (
                    family,
                    _integer(record.get("index"), "index", where, 0),
                )
                _expect(key not in definitions,
                        f"{where}: duplicate definition {key}")
                count = _integer(record.get("operand_count"),
                                 "operand_count", where, 0)
                reference = _integer(record.get("operand_reference"),
                                     "operand_reference", where, 0)
                _expect(reference + count <= 7947,
                        f"{where}: operand range is out of bounds")
                _expect(record.get("schema_version") == 2,
                        f"{where}: unsupported definition schema")
                _expect(isinstance(record.get("mnemonic"), str) and record["mnemonic"]
                        and isinstance(record.get("isa_set"), str) and record["isa_set"],
                        f"{where}: missing mnemonic or isa_set")
                _expect(
                    record["mnemonic"].isascii()
                    and record["mnemonic"] == record["mnemonic"].upper()
                    and record["mnemonic"].strip() == record["mnemonic"],
                    f"{where}: mnemonic must be an exact raw uppercase name",
                )
                _expect(
                    record["isa_set"].isascii()
                    and record["isa_set"].strip() == record["isa_set"],
                    f"{where}: ISA name must be trimmed ASCII",
                )
                for flag in ("accepts_lock", "requires_protected_mode",
                             "no_compat_mode", "uses_ndsndd", "uses_vsib",
                             "is_gather", "no_source_dest_match",
                             "no_source_source_match", "accepts_zero_mask"):
                    _expect(isinstance(record[flag], bool),
                            f"{where}: {flag} must be boolean")
                mask_policy = record["mask_policy"]
                _expect(mask_policy in MASK_POLICIES,
                        f"{where}: invalid mask_policy {mask_policy!r}")
                definitions[key] = Definition(
                    family=family,
                    index=key[1],
                    mnemonic=record["mnemonic"],
                    category=record["category"],
                    isa_set=record["isa_set"],
                    isa_ext=record.get("isa_ext", ""),
                    operand_reference=reference,
                    operand_count=count,
                    operand_size_map=_integer(record.get("operand_size_map"),
                                              "operand_size_map", where, 0),
                    address_size_map=_integer(record.get("address_size_map"),
                                              "address_size_map", where, 0),
                    accepts_lock=bool(record.get("accepts_lock", False)),
                    requires_protected_mode=bool(
                        record.get("requires_protected_mode", False)),
                    no_compat_mode=bool(record.get("no_compat_mode", False)),
                    uses_ndsndd=record["uses_ndsndd"],
                    uses_vsib=record["uses_vsib"],
                    is_gather=record["is_gather"],
                    no_source_dest_match=record["no_source_dest_match"],
                    no_source_source_match=record["no_source_source_match"],
                    mask_policy=mask_policy,
                    accepts_zero_mask=record["accepts_zero_mask"],
                )
            elif kind == "operand":
                _require_fields(record, (
                    "action", "element_type", "encoding", "index",
                    "schema_version", "semantic_type", "sizes", "visibility",
                ), where)
                index = _integer(record.get("index"), "index", where, 0)
                _expect(index not in operands, f"{where}: duplicate operand {index}")
                sizes = record.get("sizes")
                _expect(
                    isinstance(sizes, list) and len(sizes) == 3
                    and all(isinstance(x, int) and not isinstance(x, bool) and x >= 0
                            for x in sizes),
                    f"{where}: invalid operand sizes",
                )
                _expect(record.get("visibility") in
                        ("EXPLICIT", "HIDDEN", "IMPLICIT"),
                        f"{where}: invalid visibility")
                _expect(record.get("action") in
                        ("READ", "WRITE", "READWRITE", "READ_CONDWRITE",
                         "CONDWRITE", "CONDREAD", "CONDREAD_WRITE"),
                        f"{where}: invalid action")
                _expect(record.get("semantic_type"),
                        f"{where}: missing semantic_type")
                _expect(record.get("schema_version") == 2,
                        f"{where}: unsupported operand schema")
                operands[index] = Operand(
                    index=index,
                    visibility=record["visibility"],
                    action=record["action"],
                    semantic_type=record["semantic_type"],
                    sizes=tuple(sizes),
                    encoding=record.get("encoding"),
                    element_type=record.get("element_type", "INVALID"),
                    implicit=record.get("implicit"),
                )
            elif kind == "path":
                _require_fields(record, (
                    "definition_ref", "encoding_info_class", "layout", "mode",
                    "path_id", "profile", "provenance", "schema_version",
                    "selectors", "source_revision", "validity",
                ), where)
                profile = record.get("profile")
                _expect(profile in PROFILE_IDS,
                        f"{where}: unsupported profile {profile!r}")
                _expect(record.get("mode") == profile,
                        f"{where}: profile and mode disagree")
                path_id = record.get("path_id")
                _expect(isinstance(path_id, str) and bool(path_id),
                        f"{where}: invalid path_id")
                path_key = (profile, path_id)
                _expect(path_key not in seen_path_ids,
                        f"{where}: duplicate path_id {path_id} in {profile}")
                seen_path_ids.add(path_key)
                _expect(record.get("schema_version") == 2,
                        f"{where}: unsupported path schema")
                ref = record.get("definition_ref")
                _expect(isinstance(ref, dict), f"{where}: invalid definition_ref")
                family = ref.get("encoding_family")
                _expect(family in ENCODING_FAMILIES,
                        f"{where}: invalid definition_ref family")
                local_index = _integer(ref.get("family_local_index"),
                                       "family_local_index", where, 0)
                _expect((family, local_index) in definitions,
                        f"{where}: dangling definition_ref "
                        f"{family}:{local_index}")
                selectors = record.get("selectors")
                _expect(isinstance(selectors, list) and bool(selectors),
                        f"{where}: selectors must be a nonempty list")
                parsed_selectors: list[Selector] = []
                used: set[str] = set()
                opcode_count = 0
                for position, item in enumerate(selectors):
                    _expect(isinstance(item, dict), f"{where}: invalid selector")
                    node = item.get("node")
                    _expect(node in SELECTOR_NODES,
                            f"{where}: unknown selector node {node!r}")
                    if node != "OPCODE":
                        _expect(node not in used,
                                f"{where}: repeated selector {node}")
                        used.add(node)
                    index = _integer(item.get("index"), "selector index",
                                     where, 0)
                    if node == "OPCODE":
                        _expect(index < 65536, f"{where}: opcode index is too large")
                        opcode_count += 1
                        opcode = _integer(item.get("opcode"), "opcode",
                                          where, 0, 255)
                    else:
                        _expect("opcode" not in item,
                                f"{where}: non-opcode selector has opcode")
                        opcode = None
                    parsed_selectors.append(Selector(node, index, opcode))
                _expect(opcode_count > 0, f"{where}: path has no opcode selectors")
                selector_map = {
                    selector.node: selector.index
                    for selector in parsed_selectors if selector.node != "OPCODE"
                }
                _check_selector_domains(selector_map, where)
                validity = record.get("validity")
                _expect(isinstance(validity, dict), f"{where}: missing validity")
                _expect(isinstance(
                    validity.get("requires_protected_mode"), bool),
                    f"{where}: validity.requires_protected_mode must be boolean")
                layout = record.get("layout")
                _expect(isinstance(record.get("encoding_info_class"), int)
                        and not isinstance(record["encoding_info_class"], bool),
                        f"{where}: missing encoding_info_class")
                _validate_layout(layout, where)
                _check_path_metadata(record, profile, where)
                paths.append(DescriptorPath(
                    profile=profile,
                    path_id=path_id,
                    family=family,
                    definition_index=local_index,
                    selectors=tuple(parsed_selectors),
                    validity_protected=bool(
                        validity.get("requires_protected_mode", False)),
                    encoding_info_class=record["encoding_info_class"],
                    layout=layout,
                ))
            else:
                raise RuleInputError(f"{where}: unknown record kind {kind!r}")
    _expect(header is not None, "rule file has no header")
    if check_counts:
        counts = {
            "definition": len(definitions),
            "operand": len(operands),
            "path": len(paths),
        }
        _expect(counts == EXPECTED_COUNTS,
                f"input record counts {counts} do not match {EXPECTED_COUNTS}")
    for operand in operands.values():
        _expect(operand.index < 7947, "operand index out of range")
    for path in paths:
        definition = definitions[(path.family, path.definition_index)]
        for index in range(definition.operand_reference,
                           definition.operand_reference + definition.operand_count):
            _expect(index in operands,
                    f"definition {path.family}:{path.definition_index} "
                    f"references missing operand {index}")
    return RuleSet(header, definitions, operands, tuple(paths))


def _check_selector_domains(selectors: dict[str, int], where: str) -> None:
    domains = {
        "ADDRESS_SIZE": (0, 2), "EMVEX": (0, 63),
        "EVEX_B": (0, 1), "MANDATORY_PREFIX": (0, 4),
        "MODE_AMD": (0, 1), "MODE_CET": (0, 1),
        "MODE_CLDEMOTE": (0, 1), "MODE_COMPACT": (0, 1),
        "MODE_IPREFETCH": (0, 1), "MODE_KNC": (0, 1),
        "MODE_LZCNT": (0, 1), "MODE_MPX": (0, 1),
        "MODE_TZCNT": (0, 1), "MODE_UD0_COMPAT": (0, 1),
        "MODRM_MOD_COMPACT": (0, 1), "MODRM_REG": (0, 7),
        "MODRM_RM": (0, 7), "MVEX_E": (0, 1),
        "OPERAND_SIZE": (0, 2), "PREFIX_GROUP1": (0, 1),
        "REX_B": (0, 1), "REX_W": (0, 1),
        "VECTOR_LENGTH": (0, 2), "VEX": (0, 16), "XOP": (0, 10),
    }
    for node, index in selectors.items():
        low, high = domains[node]
        _expect(low <= index <= high,
                f"{where}: selector {node}={index} is outside {low}..{high}")


def _validate_layout(layout, where: str) -> None:
    _expect(isinstance(layout, dict), f"{where}: missing layout")
    for field in (
        "flags", "force_reg_form", "has_displacement", "has_immediate_0",
        "has_immediate_1", "has_modrm",
    ):
        _expect(field in layout, f"{where}: layout missing {field}")
    _expect(isinstance(layout["has_modrm"], bool)
            and isinstance(layout["force_reg_form"], bool)
            and isinstance(layout["has_displacement"], bool)
            and isinstance(layout["has_immediate_0"], bool)
            and isinstance(layout["has_immediate_1"], bool),
            f"{where}: layout boolean has wrong type")
    _expect(isinstance(layout["flags"], int)
            and not isinstance(layout["flags"], bool),
            f"{where}: layout flags must be an integer")
    sizes = layout.get("displacement_sizes")
    _expect(isinstance(sizes, list) and len(sizes) == 3
            and all(isinstance(x, int) and x in (0, 8, 16, 32, 64)
                    for x in sizes),
            f"{where}: invalid displacement_sizes")
    immediate = layout.get("immediate_sizes")
    _expect(isinstance(immediate, list) and len(immediate) == 2
            and all(isinstance(row, list) and len(row) == 3
                    and all(isinstance(x, int) and x in (0, 4, 8, 16, 32, 64)
                            for x in row) for row in immediate),
            f"{where}: invalid immediate_sizes")


def _check_path_metadata(record: dict, profile: str, where: str) -> None:
    _expect(record.get("source_revision") == ZYDIS_REVISION,
            f"{where}: source_revision mismatch")
    provenance = record.get("provenance")
    _expect(isinstance(provenance, dict), f"{where}: invalid provenance")
    _require_fields(provenance, ("profile_settings", "zydis_revision",
                                 "zycore_revision"), where)
    settings = provenance.get("profile_settings")
    if settings is not None:
        _expect(
            (settings.get("machine_mode"), settings.get("stack_width"))
            == PROFILE_SETTINGS[profile],
            f"{where}: path profile settings disagree with header",
        )
    zydis = provenance.get(
        "zydis_revision", provenance.get("source_revision"))
    _expect(provenance.get("zycore_revision") == ZYCORE_REVISION,
            f"{where}: Zycore revision mismatch")
    _expect(zydis == ZYDIS_REVISION and
            provenance.get("zydis_revision") == ZYDIS_REVISION,
            f"{where}: Zydis revision mismatch")


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


@dataclass
class Decoded:
    mode: int
    encoding: str
    map: str
    opcodes: tuple[int, ...]
    prefix_len: int
    modrm_offset: int
    modrm: int | None = None
    rex_w: int = 0
    rex_b: int = 0
    mandatory: int = 1
    prefix_group1: int = 0
    has_osz: bool = False
    has_asz: bool = False
    vex_index: int = 0
    xop_index: int = 0
    emvex_index: int = 0
    vector_length: int = 0
    evex_b: int = 0
    mvex_e: int = 0
    mode_features: dict[str, int] | None = None

    def selector_value(self, node: str) -> int | None:
        values = {
            "ADDRESS_SIZE": (
                (0 if self.has_asz else 1) if self.mode == 32
                else (1 if self.has_asz else 2)
            ),
            "EMVEX": self.emvex_index,
            "EVEX_B": self.evex_b,
            "MANDATORY_PREFIX": self.mandatory,
            "MODE_AMD": 0,
            "MODE_CET": 1,
            "MODE_CLDEMOTE": 1,
            "MODE_COMPACT": 0 if self.mode == 64 else 1,
            "MODE_IPREFETCH": 1,
            "MODE_KNC": 0,
            "MODE_LZCNT": 1,
            "MODE_MPX": 1,
            "MODE_TZCNT": 1,
            "MODE_UD0_COMPAT": 0,
            "MODRM_MOD_COMPACT": (
                None if self.modrm is None
                else (0 if self.modrm & 0xC0 == 0xC0 else 1)
            ),
            "MODRM_REG": (
                None if self.modrm is None else (self.modrm >> 3) & 7
            ),
            "MODRM_RM": (
                None if self.modrm is None else self.modrm & 7
            ),
            "MVEX_E": self.mvex_e,
            "OPERAND_SIZE": (
                2 if self.mode == 64 and self.rex_w
                else (0 if self.has_osz else 1)
            ),
            "PREFIX_GROUP1": self.prefix_group1,
            "REX_B": self.rex_b,
            "REX_W": self.rex_w,
            "VECTOR_LENGTH": self.vector_length,
            "VEX": self.vex_index,
            "XOP": self.xop_index,
        }
        return values[node]


@dataclass(frozen=True)
class Match:
    path: DescriptorPath
    definition: Definition
    length: int
    operands: tuple[Operand, ...]
    tier: str


LEGACY_PREFIXES = {
    0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3,
}
VEX_MAPS = {0: "DEFAULT", 1: "0F", 2: "0F38", 3: "0F3A"}
XOP_MAPS = {8: "XOP8", 9: "XOP9", 10: "XOPA"}
EVEX_MAPS = {1: "0F", 2: "0F38", 3: "0F3A", 5: "MAP5", 6: "MAP6"}
MVEX_MAPS = {0: "DEFAULT", 1: "0F", 2: "0F38", 3: "0F3A"}


def _need(data: bytes, index: int, width: int) -> int:
    if index + width > len(data):
        raise LookupError("truncated")
    return int.from_bytes(data[index:index + width], "little")


def _prefix_scan(data: bytes, mode: int) -> tuple[int, dict]:
    index = 0
    state = {
        "has_osz": False, "has_asz": False, "mandatory": 1,
        "group1": 0, "rex": None, "lock": False,
    }
    while index < len(data):
        byte = data[index]
        if byte == 0xF0:
            state["lock"] = True
        elif byte in (0xF2, 0xF3):
            state["group1"] = 1
            state["mandatory"] = 3 if byte == 0xF3 else 4
        elif byte == 0x66:
            state["has_osz"] = True
            if state["mandatory"] == 1:
                state["mandatory"] = 2
        elif byte == 0x67:
            state["has_asz"] = True
        elif byte in LEGACY_PREFIXES:
            pass
        elif mode == 64 and 0x40 <= byte <= 0x4F:
            state["rex"] = byte
            index += 1
            continue
        else:
            break
        state["rex"] = None
        index += 1
    return index, state


def parse_bytes(data: bytes, mode: int) -> Decoded:
    """Parse the prefix/opcode portion without choosing or validating a rule."""
    index, state = _prefix_scan(data, mode)
    if index >= len(data):
        raise LookupError("no opcode")
    first = data[index]
    following = data[index + 1] if index + 1 < len(data) else 0
    no_extension_prefix = (
        state["rex"] is None and not state["lock"] and state["mandatory"] == 1
    )
    vector_candidate = (
        (following & 0xF0) >= 0xC0 or mode == 64
    ) and no_extension_prefix
    common = dict(
        mode=mode, prefix_len=index, has_osz=state["has_osz"],
        has_asz=state["has_asz"], mandatory=state["mandatory"],
        prefix_group1=state["group1"],
    )
    if first in (0xC4, 0xC5, 0x62) and vector_candidate:
        if first in (0xC4, 0xC5):
            if first == 0xC4:
                p1 = _need(data, index + 1, 1)
                p2 = _need(data, index + 2, 1)
                mm, pp = p1 & 0x1F, p2 & 3
                if mm not in VEX_MAPS:
                    raise LookupError("reserved VEX map")
                w = (p2 >> 7) & 1
                length = (p2 >> 2) & 1
                vex_index = mm + (pp << 2) + 1
                prefix_len = 3
                rex_b = 1 - ((p1 >> 5) & 1)
            else:
                p1 = _need(data, index + 1, 1)
                mm, pp = 1, p1 & 3
                w, length = 0, (p1 >> 2) & 1
                vex_index = 1 + (pp << 2) + 1
                prefix_len = 2
                rex_b = 0
            opcode_index = index + prefix_len
            opcode = _need(data, opcode_index, 1)
            return Decoded(
                encoding="VEX", map=VEX_MAPS[mm], opcodes=(first, opcode),
                modrm_offset=opcode_index + 1, rex_w=w, rex_b=rex_b,
                vex_index=vex_index, vector_length=length, **common,
            )
        p1 = _need(data, index + 1, 1)
        p2 = _need(data, index + 2, 1)
        p3 = _need(data, index + 3, 1)
        pp, w = p2 & 3, (p2 >> 7) & 1
        if (p2 >> 2) & 1:
            if (p1 & 7) not in (1, 2, 3, 5, 6):
                raise LookupError("reserved EVEX map")
            if (p1 >> 3) & 1:
                raise LookupError("reserved EVEX P1")
            mm = p1 & 7
            length = (p3 >> 5) & 3
            b = (p3 >> 4) & 1
            aaa = p3 & 7
            z = (p3 >> 7) & 1
            v2 = not ((p3 >> 3) & 1)
            if z and aaa == 0:
                raise LookupError("reserved EVEX zeroing")
            if mode == 32 and v2:
                raise LookupError("reserved EVEX V2")
            if not b and length == 3:
                raise LookupError("reserved EVEX LL")
            opcode_index = index + 4
            opcode = _need(data, opcode_index, 1)
            return Decoded(
                encoding="EVEX", map=EVEX_MAPS[mm], opcodes=(first, opcode),
                modrm_offset=opcode_index + 1, rex_w=w,
                rex_b=1 - ((p1 >> 5) & 1), emvex_index=mm + (pp << 3) + 1,
                vector_length=length, evex_b=b, **common,
            )
        if mode != 64 or (p1 & 0xF) not in MVEX_MAPS:
            raise LookupError("reserved MVEX map/mode")
        mm = p1 & 0xF
        opcode_index = index + 4
        opcode = _need(data, opcode_index, 1)
        return Decoded(
            encoding="MVEX", map=MVEX_MAPS[mm], opcodes=(first, opcode),
            modrm_offset=opcode_index + 1, rex_w=w,
            rex_b=1 - ((p1 >> 5) & 1), emvex_index=mm + (pp << 2) + 33,
            vector_length=2, mvex_e=(p3 >> 7) & 1, **common,
        )
    if first == 0x8F and (following & 0x1F) >= 8:
        if not no_extension_prefix:
            raise LookupError("prefixed XOP")
        p1 = _need(data, index + 1, 1)
        p2 = _need(data, index + 2, 1)
        mm = p1 & 0x1F
        if mm not in XOP_MAPS:
            raise LookupError("reserved XOP map")
        pp = p2 & 3
        w, length = (p2 >> 7) & 1, (p2 >> 2) & 1
        opcode_index = index + 3
        opcode = _need(data, opcode_index, 1)
        return Decoded(
            encoding="XOP", map=XOP_MAPS[mm], opcodes=(first, opcode),
            modrm_offset=opcode_index + 1, rex_w=w,
            rex_b=1 - ((p1 >> 5) & 1), xop_index=(mm - 8) + pp * 3 + 1,
            vector_length=length, **common,
        )
    # Legacy and 3DNow!, with the REX fields from the last REX prefix.
    rex = state["rex"] or 0
    rex_w, rex_b = ((rex >> 3) & 1, rex & 1) if mode == 64 else (0, 0)
    opcode_index = index
    if first == 0x0F:
        _need(data, index + 1, 1)
        second = data[index + 1]
        if second == 0x0F:
            # A 3DNow! suffix is read later, after ModR/M and addressing.
            return Decoded(
                encoding="3DNOW", map="0F0F", opcodes=(0x0F, 0x0F),
                modrm_offset=index + 2, rex_w=rex_w, rex_b=rex_b, **common,
            )
        if second in (0x38, 0x3A):
            third = _need(data, index + 2, 1)
            return Decoded(
                encoding="LEGACY",
                map="0F38" if second == 0x38 else "0F3A",
                opcodes=(0x0F, second, third), modrm_offset=index + 3,
                rex_w=rex_w, rex_b=rex_b, **common,
            )
        return Decoded(
            encoding="LEGACY", map="0F", opcodes=(0x0F, second),
            modrm_offset=index + 2, rex_w=rex_w, rex_b=rex_b, **common,
        )
    return Decoded(
        encoding="LEGACY", map="DEFAULT", opcodes=(first,),
        modrm_offset=index + 1, rex_w=rex_w, rex_b=rex_b, **common,
    )


def _read_modrm(data: bytes, decoded: Decoded) -> None:
    if decoded.modrm_offset >= len(data):
        raise LookupError("missing ModR/M")
    decoded.modrm = data[decoded.modrm_offset]


def _optional_length(data: bytes, decoded: Decoded, layout: dict) -> tuple[int, int]:
    """Return bytes consumed by ModR/M and optional addressing, and suffix slot."""
    if not layout["has_modrm"]:
        return 0, decoded.modrm_offset
    start = decoded.modrm_offset
    _read_modrm(data, decoded)
    if layout["force_reg_form"]:
        return 1, start + 1
    modrm = decoded.modrm
    mod, rm = (modrm >> 6) & 3, modrm & 7
    consumed = 1
    if mod == 3:
        return consumed, start + consumed
    address_width = (
        16 if decoded.has_asz and decoded.mode == 32
        else 32 if decoded.mode == 32 or decoded.has_asz else 64
    )
    displacement = 0
    if address_width == 16:
        if mod == 0 and rm == 6:
            displacement = 2
        elif mod == 1:
            displacement = 1
        elif mod == 2:
            displacement = 2
    else:
        if mod == 0 and rm == 5:
            displacement = 4
        elif mod == 1:
            displacement = 1
        elif mod == 2:
            displacement = 4
        if rm == 4:
            sib = data[start + consumed] if start + consumed < len(data) else None
            if sib is None:
                raise LookupError("missing SIB")
            consumed += 1
            base = sib & 7
            if base == 5 and mod == 0:
                displacement = max(displacement, 4)
            elif base == 5 and mod == 1:
                displacement = max(displacement, 1)
    consumed += displacement
    return consumed, start + consumed


def _sizes_index(decoded: Decoded, definition: Definition, kind: str) -> int:
    if kind == "operand":
        table = definition.operand_size_map
        if decoded.mode == 64 and decoded.rex_w:
            column = 6
        elif decoded.mode == 64:
            column = 4 + (1 if decoded.has_osz else 0)
        else:
            column = 2 + (1 if decoded.has_osz else 0)
        # The generated maps use the compact pair of decision bits exported by
        # Zydis.  Only the effective-width row is needed for immediate lengths;
        # the portable layout already stores the node value.  The width maps are
        # materialised in generated_rules.py and consulted there.
        return (table, column)
    table = definition.address_size_map
    if decoded.mode == 32:
        column = 0 if decoded.has_asz else 1
    else:
        column = 4 if decoded.has_asz else 5
    return (table, column)


def _immediate_size(decoded: Decoded, definition: Definition, layout: dict,
                    slot: int) -> int:
    row = layout["immediate_sizes"][slot]
    # The compact effective-size rows in Zydis use indexes 0..2 (16/32/64);
    # exported arrays are already indexed by those rows when legacy paths carry
    # OSZ selectors.  REX.W and 67h are handled by the selector-selected path.
    if decoded.rex_w:
        index = 2
    else:
        index = 0 if decoded.has_osz else 1
    bits = row[index]
    return bits // 8


def _displacement_size(decoded: Decoded, layout: dict) -> int:
    if not layout["has_displacement"]:
        return 0
    if decoded.mode == 32:
        return 2 if decoded.has_asz else 4
    return 4 if decoded.has_asz else 8


def _map_for(path: Path) -> str:
    family = path.family
    selector_map = path.selector_map
    opcodes = path.opcodes
    if family in ("LEGACY", "3DNOW"):
        if family == "3DNOW":
            return "0F0F"
        if len(opcodes) >= 3 and opcodes[0] == 0x0F and opcodes[1] == 0x38:
            return "0F38"
        if len(opcodes) >= 3 and opcodes[0] == 0x0F and opcodes[1] == 0x3A:
            return "0F3A"
        if len(opcodes) >= 2 and opcodes[0] == 0x0F:
            return "0F"
        return "DEFAULT"
    if family == "VEX":
        index = selector_map.get("VEX", 0)
        return VEX_MAPS.get((index - 1) % 4, "BAD") if index else "BAD"
    if family == "XOP":
        index = selector_map.get("XOP", 0)
        return XOP_MAPS.get((index - 1) % 3 + 8, "BAD") if index else "BAD"
    if family in ("EVEX", "MVEX"):
        index = selector_map.get("EMVEX", 0)
        if family == "EVEX":
            return EVEX_MAPS.get((index - 1) % 8, "BAD") if index else "BAD"
        return MVEX_MAPS.get((index - 33) % 4, "BAD") if index >= 33 else "BAD"
    return "BAD"


class DescriptorEngine:
    def __init__(self, rules: RuleSet, policy_names: Iterable[str] = ()):
        self.rules = rules
        self.policy = set(policy_names)
        self.pages: dict[tuple[int, str, str, tuple[int, ...]], list[DescriptorPath]] = defaultdict(list)
        for path in rules.paths:
            opcodes = path.opcodes
            if path.family == "3DNOW":
                opcodes = opcodes[:2]
            page = (
                PROFILE_MODE[path.profile], path.family, _map_for(path),
                opcodes,
            )
            self.pages[page].append(path)
        for paths in self.pages.values():
            paths.sort(key=lambda path: (path.path_id,))

    def _matches_selectors(self, path: DescriptorPath, decoded: Decoded) -> bool:
        for selector in path.selectors:
            if selector.node == "OPCODE":
                continue
            value = decoded.selector_value(selector.node)
            if selector.node in ("MANDATORY_PREFIX", "VEX", "XOP") and selector.index == 0:
                # Zero is the decoder's fallback branch, not a value selected by
                # a prefix.  Fallbacks are tested in a second pass.
                continue
            if value != selector.index:
                return False
        return True

    @staticmethod
    def _is_fallback(path: Path) -> bool:
        return any(
            selector.node in ("MANDATORY_PREFIX", "VEX", "XOP")
            and selector.index == 0
            for selector in path.selectors
        )

    def resolve(self, data: bytes, mode: int) -> tuple[int, int] | Match | None:
        """Resolve bytes to a compact result tuple or a full Match."""
        if mode not in (32, 64):
            return (0, 1)
        try:
            decoded = parse_bytes(data, mode)
            opcodes = decoded.opcodes
            if decoded.encoding == "3DNOW":
                candidates = [
                    path for page, paths in self.pages.items()
                    for path in paths
                    if page[0] == mode and page[1] == "3DNOW"
                    and len(path.opcodes) == 3
                ]
            else:
                candidates = self.pages.get(
                    (mode, decoded.encoding, decoded.map, opcodes), [])
            if not candidates:
                return (0, 1)
            if decoded.modrm_offset < len(data):
                decoded.modrm = data[decoded.modrm_offset]
            # Two passes implement the decoder tree's fallback branch.  A path
            # with index 0 is considered only when no exact-prefix leaf matches.
            for fallback in (False, True):
                matched: list[tuple[DescriptorPath, int, dict]] = []
                for path in candidates:
                    if self._is_fallback(path) != fallback:
                        continue
                    if not self._matches_selectors(path, decoded):
                        continue
                    definition = self.rules.definition_for(path)
                    if decoded.mode == 32 and path.validity_protected:
                        continue
                    if path.family in ("LEGACY", "3DNOW"):
                        # LOCK is part of PrefixGroup1's configured behavior.
                        has_lock = any(byte == 0xF0 for byte in data[:decoded.prefix_len])
                        if has_lock and not definition.accepts_lock:
                            continue
                    if path.validity_protected and definition.requires_protected_mode:
                        pass
                    consumed, suffix = _optional_length(data, decoded, path.layout)
                    total = suffix + _displacement_size(decoded, path.layout)
                    if path.layout["has_immediate_0"]:
                        total += _immediate_size(decoded, definition, path.layout, 0)
                    if path.layout["has_immediate_1"]:
                        total += _immediate_size(decoded, definition, path.layout, 1)
                    if path.family == "3DNOW":
                        # The suffix byte follows optional addressing.  Its byte
                        # participates in the page key only after it is located.
                        if total >= len(data):
                            continue
                        suffix_opcode = data[total]
                        if (path.opcodes[-1] != suffix_opcode):
                            continue
                        total += 1
                    if total > 15:
                        continue
                    if total > len(data):
                        raise LookupError("truncated length")
                    if not self._matches_layout_constraints(path, decoded):
                        continue
                    matched.append((path, total, {}))
                if len(matched) == 1:
                    path, length, _ = matched[0]
                    definition = self.rules.definition_for(path)
                    operands = self.rules.operands_for(definition)
                    tier = (
                        "full" if path.family == "LEGACY"
                        and definition.mnemonic in self.policy else "isa"
                    )
                    return Match(path, definition, length, operands, tier)
                if len(matched) > 1:
                    # Equivalent aliases are accepted only when they describe
                    # the same effective result.
                    first = matched[0]
                    signatures = {
                        (
                            self.rules.definition_for(item[0]).mnemonic,
                            self.rules.definition_for(item[0]).isa_set,
                            item[1],
                        )
                        for item in matched
                    }
                    if len(signatures) != 1:
                        raise LookupError("conflicting rules")
                    path, length, _ = first
                    definition = self.rules.definition_for(path)
                    operands = self.rules.operands_for(definition)
                    tier = (
                        "full" if path.family == "LEGACY"
                        and definition.mnemonic in self.policy else "isa"
                    )
                    return Match(path, definition, length, operands, tier)
        except (LookupError, IndexError):
            return (0, 1)
        return (0, 1)

    def _matches_layout_constraints(self, path: DescriptorPath, decoded: Decoded) -> bool:
        # All selectors were checked above.  Boolean layout fields are fixed by
        # the exported path, not selected from bytes.
        return True


def compact_word(result) -> int:
    if isinstance(result, tuple):
        return result[1] if result[0] == 0 else 0
    return result.length | (0x123 << 8)
