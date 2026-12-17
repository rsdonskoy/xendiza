"""Pinned Zydis decoder-tree adapter for the M0 coverage audit."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable


class AuditError(RuntimeError):
    """Raised for unsupported or malformed pinned decoder data."""


FILTER_TYPE_NAMES = {
    "ZYDIS_NODETYPE_FILTER_XOP": "XOP",
    "ZYDIS_NODETYPE_FILTER_VEX": "VEX",
    "ZYDIS_NODETYPE_FILTER_EMVEX": "EMVEX",
    "ZYDIS_NODETYPE_FILTER_OPCODE": "OPCODE",
    "ZYDIS_NODETYPE_FILTER_MODE": "MODE",
    "ZYDIS_NODETYPE_FILTER_MODE_COMPACT": "MODE_COMPACT",
    "ZYDIS_NODETYPE_FILTER_MODRM_MOD": "MODRM_MOD",
    "ZYDIS_NODETYPE_FILTER_MODRM_MOD_COMPACT": "MODRM_MOD_COMPACT",
    "ZYDIS_NODETYPE_FILTER_MODRM_REG": "MODRM_REG",
    "ZYDIS_NODETYPE_FILTER_MODRM_RM": "MODRM_RM",
    "ZYDIS_NODETYPE_FILTER_PREFIX_GROUP1": "PREFIX_GROUP1",
    "ZYDIS_NODETYPE_FILTER_MANDATORY_PREFIX": "MANDATORY_PREFIX",
    "ZYDIS_NODETYPE_FILTER_OPERAND_SIZE": "OPERAND_SIZE",
    "ZYDIS_NODETYPE_FILTER_ADDRESS_SIZE": "ADDRESS_SIZE",
    "ZYDIS_NODETYPE_FILTER_VECTOR_LENGTH": "VECTOR_LENGTH",
    "ZYDIS_NODETYPE_FILTER_REX_W": "REX_W",
    "ZYDIS_NODETYPE_FILTER_REX_B": "REX_B",
    "ZYDIS_NODETYPE_FILTER_EVEX_B": "EVEX_B",
    "ZYDIS_NODETYPE_FILTER_MVEX_E": "MVEX_E",
    "ZYDIS_NODETYPE_FILTER_MODE_AMD": "MODE_AMD",
    "ZYDIS_NODETYPE_FILTER_MODE_KNC": "MODE_KNC",
    "ZYDIS_NODETYPE_FILTER_MODE_MPX": "MODE_MPX",
    "ZYDIS_NODETYPE_FILTER_MODE_CET": "MODE_CET",
    "ZYDIS_NODETYPE_FILTER_MODE_LZCNT": "MODE_LZCNT",
    "ZYDIS_NODETYPE_FILTER_MODE_TZCNT": "MODE_TZCNT",
    "ZYDIS_NODETYPE_FILTER_MODE_WBNOINVD": "MODE_WBNOINVD",
    "ZYDIS_NODETYPE_FILTER_MODE_CLDEMOTE": "MODE_CLDEMOTE",
    "ZYDIS_NODETYPE_FILTER_MODE_IPREFETCH": "MODE_IPREFETCH",
    "ZYDIS_NODETYPE_FILTER_MODE_UD0_COMPAT": "MODE_UD0_COMPAT",
    "ZYDIS_NODETYPE_FILTER_MODE_CENTAUR": "MODE_CENTAUR",
}

SUPPORTED_FILTERS = set(FILTER_TYPE_NAMES.values()) - {"MODE_CENTAUR"}

# ZydisDecoderInit enables these decoder modes by default in v4.1.1.
DEFAULT_DECODER_MODES = {
    "MODE_AMD": 0,
    "MODE_KNC": 0,
    "MODE_MPX": 1,
    "MODE_CET": 1,
    "MODE_LZCNT": 1,
    "MODE_TZCNT": 1,
    "MODE_WBNOINVD": 0,
    "MODE_CLDEMOTE": 1,
    "MODE_IPREFETCH": 1,
    "MODE_UD0_COMPAT": 0,
}

TABLE_RE = re.compile(
    r"const\s+ZydisDecoderTreeNode\s+(\w+)\s*\[\]\[(\d+)\]\s*=\s*\{(.*?)\n\};",
    re.S,
)
ROW_RE = re.compile(r"\{([^{}]*)\}", re.S)
ENTRY_RE = re.compile(
    r"ZYDIS_(INVALID|FILTER\(([^,]+),\s*([^)]+)\)|DEFINITION\(([^,]+),\s*([^)]+)\))"
)


def _parse_value(text: str) -> int:
    return int(text.strip(), 0)


def parse_decoder_tables(path: Path) -> dict[str, list[list[tuple[Any, ...]]]]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise AuditError(f"cannot read pinned decoder tables {path}: {exc}") from exc
    tables: dict[str, list[list[tuple[Any, ...]]]] = {}
    for table_match in TABLE_RE.finditer(text):
        name = table_match.group(1)
        declared_width = int(table_match.group(2))
        body = table_match.group(3)
        rows: list[list[tuple[Any, ...]]] = []
        for row_match in ROW_RE.finditer(body):
            row_text = row_match.group(1)
            entries: list[tuple[Any, ...]] = []
            for entry_match in ENTRY_RE.finditer(row_text):
                kind = entry_match.group(1)
                if kind == "INVALID":
                    entries.append(("invalid",))
                elif kind.startswith("FILTER("):
                    filter_type = entry_match.group(2).strip()
                    short = FILTER_TYPE_NAMES.get(
                        filter_type, filter_type.replace("ZYDIS_NODETYPE_", "")
                    )
                    entries.append(("filter", short, _parse_value(entry_match.group(3))))
                else:
                    entries.append(
                        ("def", _parse_value(entry_match.group(4)),
                         _parse_value(entry_match.group(5)))
                    )
            if not entries:
                raise AuditError(f"empty row in decoder table {name}")
            if len(entries) != declared_width:
                raise AuditError(
                    f"decoder table {name} row has {len(entries)} children, "
                    f"expected {declared_width}"
                )
            rows.append(entries)
        tables[name] = rows
    if "FILTERS_OPCODE" not in tables:
        raise AuditError(f"no decoder tables found in {path}")
    return tables


def _profile_mode(profile: dict[str, Any]) -> int:
    machine_mode = profile.get("machine_mode", "")
    if machine_mode.endswith("LEGACY_32"):
        return 32
    if machine_mode.endswith("LONG_64"):
        return 64
    raise AuditError(f"unsupported audit profile machine mode: {machine_mode}")


def _branch_policy(filter_name: str, index: int, mode: int) -> tuple[bool, str]:
    if filter_name not in SUPPORTED_FILTERS:
        raise AuditError(f"unsupported decoder-tree filter: {filter_name}")
    if filter_name == "MODE":
        expected = 1 if mode == 32 else 2
        if index == expected:
            return True, ""
        return False, "mode-16" if index == 0 else "mode-unsupported"
    if filter_name == "MODE_COMPACT":
        expected = 1 if mode == 32 else 0
        if index == expected:
            return True, ""
        return False, "mode-compact"
    if filter_name in DEFAULT_DECODER_MODES:
        expected = DEFAULT_DECODER_MODES[filter_name]
        if index == expected:
            return True, ""
        suffix = "disabled" if expected == 1 else "enabled"
        return False, f"decoder-mode-{filter_name.removeprefix('MODE_')}-{suffix}"
    if filter_name == "VEX" and index == 0 and mode == 64:
        return False, "legacy-branch-of-vector-prefix-in-64-bit"
    if filter_name == "EMVEX":
        if index == 0 and mode == 64:
            return False, "legacy-branch-of-vector-prefix-in-64-bit"
        if index >= 33 and mode == 32:
            return False, "mvex-requires-long-64"
    return True, ""


def enumerate_leaves(
    tables: dict[str, list[list[tuple[Any, ...]]]],
    profile: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    mode = _profile_mode(profile)
    leaves: list[dict[str, Any]] = []
    exclusions: list[dict[str, Any]] = []

    def child(node: tuple[Any, ...], index: int) -> tuple[Any, ...]:
        if node[0] != "filter":
            raise AuditError(f"cannot select child of non-filter node {node!r}")
        _, filter_name, row = node
        table = tables.get("FILTERS_" + filter_name)
        if table is None or row >= len(table) or index >= len(table[row]):
            raise AuditError(
                f"decoder-tree child out of range: {filter_name} row {row} index {index}"
            )
        return table[row][index]

    def always_defined(node: tuple[Any, ...]) -> bool:
        # Only prove totality for selectors with known exhaustive domains.
        if node[0] != "filter":
            return node[0] == "def"
        name = node[1]
        if name in ("MODRM_REG", "MODRM_RM"):
            domain = range(8)
        elif name == "REX_W":
            # This check applies only below legacy mandatory-prefix nodes.
            domain = range(1 if mode == 32 else 2)
        elif name == "MODE_COMPACT" or name in DEFAULT_DECODER_MODES:
            domain = [i for i in range(2) if _branch_policy(name, i, mode)[0]]
        else:
            return False
        return all(always_defined(child(node, i)) for i in domain)

    def walk(node: tuple[Any, ...], path: list[tuple[str, int]]) -> None:
        kind = node[0]
        if kind == "invalid":
            return
        if kind == "def":
            leaves.append({
                "path": list(path),
                "definition_encoding_class": node[1],
                "definition_id": node[2],
            })
            return
        _, filter_name, row = node
        if filter_name not in SUPPORTED_FILTERS:
            raise AuditError(
                f"unsupported decoder-tree filter {filter_name} at path {path!r}"
            )
        table = tables.get("FILTERS_" + filter_name)
        if table is None or row >= len(table):
            raise AuditError(f"missing decoder-tree row {filter_name}[{row}]")
        for index, entry in enumerate(table[row]):
            allowed, reason = _branch_policy(filter_name, index, mode)
            if not allowed:
                if entry[0] != "invalid":
                    exclusions.append({
                        "path": list(path),
                        "filter": filter_name,
                        "index": index,
                        "reason": reason,
                    })
                continue
            if entry[0] == "invalid":
                continue
            # Fallback is taken only on an invalid primary branch. A failed
            # witness search by itself never establishes unreachability.
            if (filter_name == "MANDATORY_PREFIX" and index == 0
                    and not any(name in ("VEX", "EMVEX", "XOP") and value
                                for name, value in path)
                    and all(always_defined(child(node, i)) for i in range(1, 5))):
                exclusions.append({
                    "path": path + [(filter_name, index)],
                    "reason": "mandatory-prefix-fallback-unreachable",
                })
                continue
            walk(entry, path + [(filter_name, index)])

    walk(("filter", "OPCODE", 0), [])
    return leaves, exclusions


def resolve_path(path: Iterable[tuple[str, int]]) -> dict[str, Any]:
    """Resolve a raw tree path to encoding, opcode map and opcode bytes."""
    encoding = "LEGACY"
    opcode_map = "DEFAULT"
    opcodes: list[int] = []
    vector_index: int | None = None
    vector_pp: int | None = None
    prefix_opcode: int | None = None
    items = list(path)

    for position, (filter_name, index) in enumerate(items):
        if filter_name == "OPCODE":
            opcodes.append(index)
            if encoding == "LEGACY":
                if opcode_map == "DEFAULT":
                    if index == 0x0F:
                        opcode_map = "0F"
                    elif index in (0xC4, 0xC5, 0x62, 0x8F):
                        # The following onlook filter decides whether the
                        # prefix byte is a vector prefix or legacy opcode.
                        pass
                elif opcode_map == "0F":
                    if index == 0x0F:
                        encoding = "3DNOW"
                        opcode_map = "0F0F"
                    elif index == 0x38:
                        opcode_map = "0F38"
                    elif index == 0x3A:
                        opcode_map = "0F3A"
            # In a vector encoding the tree's first OPCODE filter selects the
            # vector prefix byte; only opcode bytes after that filter belong
            # to the opcode stream.
        elif filter_name == "VEX":
            if index == 0:
                continue
            vector_index = position
            vector_pp = (index - 1) >> 2
            map_index = (index - 1) & 3
            encoding = "VEX"
            opcode_map = ("DEFAULT", "0F", "0F38", "0F3A")[map_index]
        elif filter_name == "XOP":
            if index == 0:
                continue
            vector_index = position
            vector_pp = ((index - 1) // 3) & 3
            map_index = (index - 1) % 3
            encoding = "XOP"
            opcode_map = ("XOP8", "XOP9", "XOPA")[map_index]
        elif filter_name == "EMVEX":
            if index == 0:
                continue
            if index <= 32:
                vector_index = position
                vector_pp = ((index - 1) >> 3) & 3
                map_index = (index - 1) & 7
                encoding = "EVEX"
                opcode_map = ("DEFAULT", "0F", "0F38", "0F3A", "MAP4",
                              "MAP5", "MAP6", "MAP7")[map_index]
            else:
                vector_index = position
                vector_pp = ((index - 33) >> 2) & 3
                map_index = (index - 33) & 3
                encoding = "MVEX"
                opcode_map = ("DEFAULT", "0F", "0F38", "0F3A")[map_index]

    if vector_index is not None:
        before = [
            index for position, (filter_name, index) in enumerate(items)
            if filter_name == "OPCODE" and position < vector_index
        ]
        if before:
            prefix_opcode = before[-1]
        opcodes = [
            index for position, (filter_name, index) in enumerate(items)
            if filter_name == "OPCODE" and position > vector_index
        ]
    return {
        "encoding": encoding,
        "map": opcode_map,
        "opcodes": opcodes,
        "vector_pp": vector_pp,
        "vector_prefix": prefix_opcode,
        "is_vector": vector_index is not None,
    }


def load_tables(source_dir: Path) -> dict[str, list[list[tuple[Any, ...]]]]:
    return parse_decoder_tables(source_dir / "src" / "Generated" / "DecoderTables.inc")
