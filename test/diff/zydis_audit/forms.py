"""Canonical form keys for the pinned decoder tree."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

from .tables import (
    SUPPORTED_FILTERS,
    AuditError,
    enumerate_leaves,
    resolve_path,
)


@dataclass
class LeafCandidate:
    path: list[tuple[str, int]]
    mode: int
    encoding: str
    map: str
    opcodes: list[int]
    definition_id: int
    definition_encoding_class: int
    selectors: tuple[str, ...]
    raw: dict[str, list[int]]
    vector_prefix: int | None
    vector_pp: int | None

    def base_key(self) -> str:
        opcode_hex = "".join(f"{byte:02x}" for byte in self.opcodes)
        selectors = "".join(f";{token}" for token in self.selectors)
        return (
            f"mode={self.mode};enc={self.encoding};map={self.map};"
            f"op={opcode_hex};def={self.definition_id}{selectors}"
        )


def _raw_observations(path: Iterable[tuple[str, int]]) -> dict[str, list[int]]:
    raw: dict[str, list[int]] = {}
    for filter_name, index in path:
        raw.setdefault(filter_name, []).append(index)
    return raw


def _single(raw: dict[str, list[int]], name: str) -> int | None:
    values = raw.get(name, [])
    return values[0] if values else None


def _has(raw: dict[str, list[int]], name: str, value: int) -> bool:
    return value in raw.get(name, [])


def canonical_selectors(
    path: Iterable[tuple[str, int]],
    mode: int,
    resolved: dict[str, Any],
) -> tuple[str, ...]:
    tokens: set[str] = set()
    for filter_name, index in path:
        if filter_name not in SUPPORTED_FILTERS:
            raise AuditError(f"unsupported decoder-tree filter: {filter_name}")
        if filter_name == "MODRM_MOD":
            tokens.add("mod:reg" if index == 3 else "mod:mem")
        elif filter_name == "MODRM_MOD_COMPACT":
            tokens.add("mod:reg" if index == 0 else "mod:mem")
        elif filter_name == "PREFIX_GROUP1":
            tokens.add(f"group1:{index}")
        elif filter_name == "MANDATORY_PREFIX":
            names = ("fallback", "none", "66", "f3", "f2")
            if index >= len(names):
                raise AuditError(f"unsupported mandatory-prefix index {index}")
            tokens.add(f"mandatory:{names[index]}")
        elif filter_name == "OPERAND_SIZE":
            if mode == 32:
                names = ("osz:66", "osz:default")
            else:
                names = ("osz:66", "osz:default", "osz:w")
            if index >= len(names):
                tokens.add(f"osz:{index}")
            else:
                tokens.add(names[index])
        elif filter_name == "ADDRESS_SIZE":
            if mode == 32:
                names = {0: "asz:16", 1: "asz:32"}
            else:
                names = {1: "asz:32", 2: "asz:64"}
            if index == 0 and mode == 64:
                tokens.add("asz:0")
            elif index == 2 and mode == 32:
                tokens.add("asz:2")
            elif index in names:
                tokens.add(names[index])
            else:
                tokens.add(f"asz:{index}")
        elif filter_name == "REX_W":
            tokens.add(f"w:{index}")
        elif filter_name == "VECTOR_LENGTH":
            if resolved["encoding"] == "EVEX":
                names = ("vl:128", "vl:256", "vl:512")
            else:
                names = ("vl:128", "vl:256")
            if index < len(names):
                tokens.add(names[index])
            else:
                tokens.add(f"vl:{index}")
        elif filter_name == "EVEX_B":
            tokens.add(f"evex-b:{index}")
        elif filter_name == "MVEX_E":
            tokens.add(f"mvex-e:{index}")
        elif filter_name in ("VEX", "XOP", "EMVEX"):
            if index == 0:
                continue
            if filter_name == "VEX":
                tokens.add(f"prefix:{resolved['vector_prefix']:02x}")
            pp = resolved.get("vector_pp")
            if pp is not None:
                tokens.add(f"pp:{pp}")
        # MODRM_REG, MODRM_RM and REX_B vary register indices and are
        # intentionally collapsed by the canonical form key.
    return tuple(sorted(tokens))


def exclusion_reason(
    mode: int,
    resolved: dict[str, Any],
    raw: dict[str, list[int]],
    selectors: tuple[str, ...],
) -> str | None:
    encoding = resolved["encoding"]
    legacy_encoding = encoding in ("LEGACY", "3DNOW")

    if mode == 32 and legacy_encoding and (_has(raw, "REX_W", 1) or _has(raw, "REX_B", 1)):
        return "rex-requires-long-64"
    if mode == 32 and encoding == "MVEX":
        return "mvex-requires-long-64"
    if mode == 32:
        if "osz:2" in selectors:
            return "operand-size-index-2-requires-long-64"
        if "asz:2" in selectors:
            return "address-size-index-2-requires-long-64"
    if mode == 64:
        if "asz:0" in selectors:
            return "address-size-index-0-requires-long-64"
        if "osz:w" in selectors and _has(raw, "REX_W", 0):
            return "operand-size-index-2-requires-w1"

    if encoding in ("VEX", "XOP") and "vl:2" in selectors:
        return "vector-length-requires-evex"
    if encoding in ("VEX",) and resolved.get("vector_prefix") == 0xC5:
        w = _single(raw, "REX_W")
        b = _single(raw, "REX_B")
        if resolved["map"] != "0F" or w == 1 or b == 1:
            return "vex2-fixed-field"

    # Prefix-group constraints that cannot be produced simultaneously by the
    # decoder's prefix collector.
    mandatory = [t for t in selectors if t.startswith("mandatory:")]
    group1 = [t for t in selectors if t.startswith("group1:")]
    if mandatory and group1:
        mandatory_value = mandatory[0].split(":", 1)[1]
        group1_value = group1[0].split(":", 1)[1]
        if mandatory_value == "none" and group1_value == "1":
            return "prefix-contradiction-none-with-group1"
        if mandatory_value == "66" and group1_value == "1":
            return "prefix-contradiction-66-with-group1"
        if mandatory_value in ("f2", "f3") and group1_value == "0":
            return "prefix-contradiction-group1-without-prefix"
    if "mandatory:none" in selectors and 0 in raw.get("OPERAND_SIZE", []):
        return "prefix-contradiction-osz-without-66"
    return None


def build_leaf_candidates(
    tables: dict[str, list[list[tuple[Any, ...]]]],
    profile: dict[str, Any],
) -> tuple[list[LeafCandidate], list[dict[str, Any]]]:
    from .tables import _profile_mode

    mode = _profile_mode(profile)
    leaves, tree_exclusions = enumerate_leaves(tables, profile)
    candidates: list[LeafCandidate] = []
    exclusions: list[dict[str, Any]] = list(tree_exclusions)
    for leaf in leaves:
        resolved = resolve_path(leaf["path"])
        raw = _raw_observations(leaf["path"])
        selectors = canonical_selectors(leaf["path"], mode, resolved)
        reason = exclusion_reason(mode, resolved, raw, selectors)
        if reason is not None:
            exclusions.append({
                "path": leaf["path"],
                "reason": reason,
                "definition_id": leaf["definition_id"],
            })
            continue
        candidates.append(LeafCandidate(
            path=leaf["path"],
            mode=mode,
            encoding=resolved["encoding"],
            map=resolved["map"],
            opcodes=resolved["opcodes"],
            definition_id=leaf["definition_id"],
            definition_encoding_class=leaf["definition_encoding_class"],
            selectors=selectors,
            raw=raw,
            vector_prefix=resolved.get("vector_prefix"),
            vector_pp=resolved.get("vector_pp"),
        ))
    return candidates, exclusions
