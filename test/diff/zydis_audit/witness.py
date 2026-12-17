"""Deterministic witness generation from pinned decoder-tree constraints."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .forms import LeafCandidate
from .tables import AuditError


MAX_INSTRUCTION_LENGTH = 15


@dataclass(frozen=True)
class EncodingInfo:
    flags: int
    has_modrm: bool
    force_reg_form: bool


def _top_level_fields(text: str) -> list[str]:
    fields: list[str] = []
    depth = 0
    start = 0
    for index, char in enumerate(text):
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
        elif char == "," and depth == 0:
            fields.append(text[start:index])
            start = index + 1
    fields.append(text[start:])
    return fields


def parse_encoding_infos(source_dir: Path) -> list[EncodingInfo]:
    path = source_dir / "src" / "Generated" / "InstructionEncodings.inc"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise AuditError(f"cannot read instruction encodings {path}: {exc}") from exc
    marker = text.find("INSTR_ENCODINGS[]")
    if marker < 0:
        raise AuditError(f"no INSTR_ENCODINGS table in {path}")
    brace = text.find("{", marker)
    if brace < 0:
        raise AuditError(f"malformed INSTR_ENCODINGS table in {path}")
    rows: list[str] = []
    depth = 0
    row_start: int | None = None
    for index in range(brace, len(text)):
        char = text[index]
        if char == "{":
            depth += 1
            if depth == 2:
                row_start = index
        elif char == "}":
            if depth == 2 and row_start is not None:
                rows.append(text[row_start:index + 1])
                row_start = None
            depth -= 1
            if depth == 0:
                break
    infos: list[EncodingInfo] = []
    for row in rows:
        inner = row[1:-1]
        fields = _top_level_fields(inner)
        if not fields:
            raise AuditError("empty instruction encoding row")
        flags_text = fields[0]
        flags = 0
        if "ZYDIS_INSTR_ENC_FLAG_HAS_MODRM" in flags_text:
            flags |= 1
        if "ZYDIS_INSTR_ENC_FLAG_HAS_DISP" in flags_text:
            flags |= 2
        if "ZYDIS_INSTR_ENC_FLAG_HAS_IMM0" in flags_text:
            flags |= 4
        if "ZYDIS_INSTR_ENC_FLAG_HAS_IMM1" in flags_text:
            flags |= 8
        if "ZYDIS_INSTR_ENC_FLAG_FORCE_REG_FORM" in flags_text:
            flags |= 16
        infos.append(EncodingInfo(
            flags=flags,
            has_modrm=bool(flags & 1),
            force_reg_form=bool(flags & 16),
        ))
    if not infos:
        raise AuditError(f"empty INSTR_ENCODINGS table in {path}")
    return infos


def _constraint(raw: dict[str, list[int]], name: str) -> tuple[int | None, bool]:
    values = sorted(set(raw.get(name, [])))
    if not values:
        return None, False
    if len(values) > 1:
        return values[0], True
    return values[0], False


def _address_width(mode: int, has67: bool) -> int:
    if mode == 32:
        return 16 if has67 else 32
    return 32 if has67 else 64


def _displacement_length(
    modrm: bytes,
    info: EncodingInfo,
    has67: bool,
    mode: int,
) -> int:
    if not info.has_modrm or not modrm or info.force_reg_form:
        return 0
    mod = (modrm[0] >> 6) & 3
    rm = modrm[0] & 7
    if mod == 3:
        return 0
    address_width = _address_width(mode, has67)
    if address_width == 16:
        if mod == 0 and rm == 6:
            return 2
        if mod == 1:
            return 1
        if mod == 2:
            return 2
        return 0
    if mod == 0:
        if rm == 5:
            return 4
        if rm == 4 and len(modrm) > 1 and (modrm[1] & 7) == 5:
            return 4
        return 0
    if mod == 1:
        return 1
    if mod == 2:
        return 4
    return 0


def _address_prefix(candidate: LeafCandidate) -> tuple[bool | None, bool]:
    asz, conflict = _constraint(candidate.raw, "ADDRESS_SIZE")
    if conflict:
        return None, True
    if asz is None:
        return False, False
    if candidate.mode == 32:
        if asz == 0:
            return True, False
        if asz == 1:
            return False, False
        return None, True
    if asz == 1:
        return True, False
    if asz == 2:
        return False, False
    return None, True


def _simulate_legacy_prefixes(
    candidate: LeafCandidate,
    has66: bool,
    has_f2: bool,
    has_f3: bool,
    has67: bool,
    w: int,
) -> bool:
    candidate_prefix = "F3" if has_f3 else "F2" if has_f2 else "66" if has66 else None
    operand_size_attr = has66
    group1 = has_f2 or has_f3
    for filter_name, index in candidate.path:
        if filter_name == "MANDATORY_PREFIX":
            if candidate_prefix is None:
                computed = 1
            elif candidate_prefix == "66":
                computed = 2
            elif candidate_prefix == "F3":
                computed = 3
            else:
                computed = 4
            if index == 0:
                if computed == 2:
                    # The fallback path restores HAS_OPERANDSIZE for an
                    # ignored 66h mandatory candidate.
                    operand_size_attr = True
            else:
                if index != computed:
                    return False
                if computed == 2:
                    operand_size_attr = False
        elif filter_name == "OPERAND_SIZE":
            if candidate.mode == 64 and w == 1:
                computed = 2
            else:
                computed = 0 if operand_size_attr else 1
            if index != computed:
                return False
        elif filter_name == "PREFIX_GROUP1":
            computed = 1 if group1 else 0
            if index != computed:
                return False
        elif filter_name == "ADDRESS_SIZE":
            if candidate.mode == 32:
                computed = 0 if has67 else 1
            else:
                computed = 1 if has67 else 2
            if index != computed:
                return False
    return True


def _legacy_prefix_plans(
    candidate: LeafCandidate,
    explore_widths: bool = False,
) -> list[tuple[bytes, bool]]:
    mandatory, mandatory_conflict = _constraint(candidate.raw, "MANDATORY_PREFIX")
    group1, group1_conflict = _constraint(candidate.raw, "PREFIX_GROUP1")
    operand_size, osz_conflict = _constraint(candidate.raw, "OPERAND_SIZE")
    rex_w, w_conflict = _constraint(candidate.raw, "REX_W")
    rex_b, b_conflict = _constraint(candidate.raw, "REX_B")
    if mandatory_conflict or group1_conflict or osz_conflict or w_conflict or b_conflict:
        return []

    has67, asz_conflict = _address_prefix(candidate)
    if has67 is None or asz_conflict:
        return []

    if candidate.mode == 32:
        w = 0
        b = 0
        if rex_w not in (None, 0) or rex_b not in (None, 0):
            return []
    else:
        w = rex_w or 0
        b = rex_b or 0
        if operand_size == 2:
            if rex_w == 0:
                return []
            w = 1

    if mandatory is None:
        mandatory_options: list[str | None] = [None]
    elif mandatory == 0:
        # An invalid no-prefix child can also select the fallback.
        mandatory_options = [None, "66", "F3", "F2"]
    elif mandatory == 1:
        mandatory_options = ["none"]
    elif mandatory == 2:
        mandatory_options = ["66"]
    elif mandatory == 3:
        mandatory_options = ["F3"]
    elif mandatory == 4:
        mandatory_options = ["F2"]
    else:
        return []

    plans: list[tuple[bytes, bool]] = []
    seen: set[tuple[bytes, bool]] = set()
    for option in mandatory_options:
        has66 = option == "66"
        has_f3 = option == "F3"
        has_f2 = option == "F2"
        if group1 == 1 and not (has_f2 or has_f3):
            if option in (None, "66"):
                if option == "66" and mandatory is not None:
                    continue
                has_f3 = True
            else:
                continue
        if group1 == 0 and (has_f2 or has_f3):
            continue
        if operand_size == 0:
            has66 = True
        elif operand_size == 1:
            if option != "66":
                has66 = False
        elif operand_size == 2 and not (candidate.mode == 64 and w == 1):
            continue
        if mandatory == 1 and has66:
            continue
        if mandatory == 3 and has_f2:
            continue
        if mandatory == 4 and has_f3:
            continue

        if not _simulate_legacy_prefixes(candidate, has66, has_f2, has_f3, has67, w):
            continue
        prefix = bytearray()
        if has_f3:
            prefix.append(0xF3)
        elif has_f2:
            prefix.append(0xF2)
        if has66:
            prefix.append(0x66)
        if has67:
            prefix.append(0x67)
        if candidate.mode == 64 and (w or b):
            rex = 0x40 | (w << 3) | b
            prefix.append(rex)
        plan = (bytes(prefix), has67)
        if plan not in seen:
            seen.add(plan)
            plans.append(plan)
    if (explore_widths and candidate.encoding == "LEGACY"
            and not ({"OPERAND_SIZE", "MANDATORY_PREFIX", "REX_W"}
                     & {name for name, _ in candidate.path})):
        base_plans = list(plans)
        for prefix, has67 in base_plans:
            extras: list[bytes] = []
            if candidate.mode == 32:
                extras.append(b"\x66" + prefix)
            else:
                extras.append(b"\x66" + prefix)
                if prefix and 0x40 <= prefix[-1] <= 0x4F:
                    extras.append(prefix[:-1] + bytes([prefix[-1] | 0x08]))
                else:
                    extras.append(prefix + bytes([0x40 | 0x08 | b]))
            for extra in extras:
                plan = (extra, has67)
                if plan not in seen:
                    seen.add(plan)
                    plans.append(plan)
    return plans


def _modrm_variants(
    candidate: LeafCandidate,
    info: EncodingInfo,
    has67: bool,
    level: int,
) -> list[bytes]:
    if not info.has_modrm:
        return [b""]
    allowed_mods = {0, 1, 2, 3}
    conflict = False
    for value in candidate.raw.get("MODRM_MOD", []):
        allowed_mods &= {value}
    for value in candidate.raw.get("MODRM_MOD_COMPACT", []):
        allowed_mods &= {3} if value == 0 else {0, 1, 2}
    if not allowed_mods:
        return []

    reg_constraints = sorted(set(candidate.raw.get("MODRM_REG", [])))
    regs = reg_constraints
    if len(regs) > 1:
        return []
    rms = sorted(set(candidate.raw.get("MODRM_RM", [])))
    if len(rms) > 1:
        return []

    if 3 in allowed_mods and 1 in allowed_mods and len(allowed_mods) > 1:
        mod_order = [3, 1]
    elif 3 in allowed_mods and len(allowed_mods) == 4:
        mod_order = [3, 1]
    elif len(allowed_mods) > 1:
        mod_order = [1] + [m for m in (0, 2, 3) if m in allowed_mods]
    else:
        mod_order = sorted(allowed_mods)
    if level == 0:
        mod_order = mod_order[:2] if len(mod_order) > 1 else mod_order
    else:
        mod_order = sorted(allowed_mods, key=lambda m: 0 if m == 3 else 1)

    if regs:
        reg_order = regs
    elif level >= 3:
        reg_order = list(range(8))
    else:
        reg_order = [0] if level == 0 else [0, 1, 2]
    address_width = _address_width(candidate.mode, has67)
    variants: list[bytes] = []
    for mod in mod_order:
        if mod == 3:
            if rms:
                rm_order = rms
            elif level >= 3:
                rm_order = list(range(8))
            else:
                rm_order = [0] if level == 0 else [0, 1, 2]
        else:
            if rms:
                rm_order = rms
            elif level >= 3:
                rm_order = list(range(8))
            else:
                rm_order = [0] if level == 0 else [0, 4, 1, 2, 5, 6, 3]
        for reg in reg_order:
            for rm in rm_order:
                if mod == 3:
                    rm_values = [rm]
                elif rm == 4 and address_width != 16 and not info.force_reg_form:
                    rm_values = [rm]
                else:
                    rm_values = [rm]
                for actual_rm in rm_values:
                    sib_indices = [0]
                    if level >= 3 and (mod != 3 and not info.force_reg_form
                              and actual_rm == 4 and address_width != 16):
                        sib_indices = list(range(8))
                    elif (level > 0 and mod != 3 and not info.force_reg_form
                            and actual_rm == 4 and address_width != 16):
                        sib_indices = [0, 1, 2]
                    for sib_index in sib_indices:
                        bytes_ = bytearray([(mod << 6) | (reg << 3) | actual_rm])
                        if (mod != 3 and not info.force_reg_form and actual_rm == 4
                                and address_width != 16):
                            bytes_.append((sib_index << 3) | 0x04)
                        variants.append(bytes(bytes_))
    # Deduplicate while preserving order.
    seen: set[bytes] = set()
    result: list[bytes] = []
    for variant in variants:
        if variant not in seen:
            seen.add(variant)
            result.append(variant)
    return result


def _vector_prefix_plans(
    candidate: LeafCandidate,
    level: int,
    explore_widths: bool = False,
) -> list[tuple[bytes, bool]]:
    encoding = candidate.encoding
    w, w_conflict = _constraint(candidate.raw, "REX_W")
    b, b_conflict = _constraint(candidate.raw, "REX_B")
    vector_length, length_conflict = _constraint(candidate.raw, "VECTOR_LENGTH")
    evex_b, evex_b_conflict = _constraint(candidate.raw, "EVEX_B")
    mvex_e, mvex_e_conflict = _constraint(candidate.raw, "MVEX_E")
    if (w_conflict or b_conflict or length_conflict or evex_b_conflict
            or mvex_e_conflict):
        return []
    b = b or 0
    pp = candidate.vector_pp if candidate.vector_pp is not None else 0
    has67, asz_conflict = _address_prefix(candidate)
    if has67 is None or asz_conflict:
        return []
    legacy_prefix = bytes([0x67]) if has67 else b""
    map_name = candidate.map
    raw_vvvv_values = [0xF] if level == 0 else [0xF, 0xE, 0xD]
    path_filters = {name for name, _ in candidate.path}

    if "REX_W" in path_filters or not explore_widths:
        w_values = [w or 0]
    else:
        w_values = [0, 1]
    if encoding == "VEX" and candidate.vector_prefix == 0xC5:
        if "REX_W" in path_filters and (w or 0) not in (0, None):
            return []
        w_values = [0]
    if encoding == "MVEX":
        l_values = [2]
        if vector_length not in (None, 2):
            return []
    elif "VECTOR_LENGTH" in path_filters or not explore_widths:
        l_values = [vector_length if vector_length is not None else 0]
    elif encoding in ("VEX", "XOP"):
        l_values = [0, 1]
    else:
        l_values = [0, 1, 2]
    if encoding in ("VEX", "XOP") and any(value not in (0, 1) for value in l_values):
        return []
    if encoding == "EVEX" and any(value not in (0, 1, 2) for value in l_values):
        return []

    plans: list[tuple[bytes, bool]] = []
    seen: set[tuple[bytes, bool]] = set()

    def append_plan(prefix: bytes) -> None:
        plan = (legacy_prefix + prefix, has67)
        if plan not in seen:
            seen.add(plan)
            plans.append(plan)

    if encoding == "VEX":
        if candidate.vector_prefix == 0xC5:
            if map_name != "0F" or b != 0:
                return []
            for l_value in l_values:
                for raw_vvvv in raw_vvvv_values:
                    append_plan(bytes([
                        0xC5,
                        (1 << 7) | (raw_vvvv << 3) | (l_value << 2) | pp,
                    ]))
            return plans
        if candidate.vector_prefix != 0xC4:
            return []
        map_code = {"DEFAULT": 0, "0F": 1, "0F38": 2, "0F3A": 3}.get(map_name)
        if map_code is None:
            return []
        raw_b = 1 - b
        byte1 = 0xC0 | (raw_b << 5) | map_code
        for w_value in w_values:
            for l_value in l_values:
                for raw_vvvv in raw_vvvv_values:
                    append_plan(bytes([
                        0xC4, byte1,
                        (w_value << 7) | (raw_vvvv << 3)
                        | (l_value << 2) | pp,
                    ]))
        return plans

    if encoding == "XOP":
        if candidate.vector_prefix != 0x8F:
            return []
        map_code = {"XOP8": 8, "XOP9": 9, "XOPA": 10}.get(map_name)
        if map_code is None:
            return []
        raw_b = 1 - b
        byte1 = 0xC0 | (raw_b << 5) | map_code
        for w_value in w_values:
            for l_value in l_values:
                for raw_vvvv in raw_vvvv_values:
                    append_plan(bytes([
                        0x8F, byte1,
                        (w_value << 7) | (raw_vvvv << 3)
                        | (l_value << 2) | pp,
                    ]))
        return plans

    if encoding == "EVEX":
        if candidate.vector_prefix != 0x62:
            return []
        map_code = {"0F": 1, "0F38": 2, "0F3A": 3,
                    "MAP5": 5, "MAP6": 6}.get(map_name)
        if map_code is None:
            return []
        b_values = [evex_b if evex_b is not None else 0]
        # Broadcast may change the memory width without an EVEX_B tree filter.
        if evex_b is None and (explore_widths or level > 0):
            b_values = [0, 1]
        masks = [(0, 0)]
        if level > 0:
            masks = [(0, 0), (1, 0), (1, 1)]
        for w_value in w_values:
            for ll in l_values:
                for raw_evb in b_values:
                    for raw_vvvv in raw_vvvv_values:
                        for aaa, z in masks:
                            raw_b = 1 - b
                            byte1 = 0xC0 | (raw_b << 5) | 0x10 | map_code
                            byte2 = (w_value << 7) | (raw_vvvv << 3) | 0x04 | pp
                            byte3 = (z << 7) | ((ll >> 1) << 6) \
                                | ((ll & 1) << 5) | (raw_evb << 4) | 0x08 | (aaa & 7)
                            append_plan(bytes([0x62, byte1, byte2, byte3]))
        return plans

    if encoding == "MVEX":
        if candidate.vector_prefix != 0x62:
            return []
        map_code = {"DEFAULT": 0, "0F": 1, "0F38": 2, "0F3A": 3}.get(map_name)
        if map_code is None:
            return []
        e_values = [mvex_e if mvex_e is not None else 0]
        if mvex_e is None and level > 1:
            e_values = [0, 1]
        sss_values = [0]
        if level > 0:
            sss_values = list(range(8))
        kkk_values = [0]
        if level > 1:
            kkk_values = [0, 1]
        for w_value in w_values:
            for raw_e in e_values:
                for sss in sss_values:
                    for kkk in kkk_values:
                        for raw_vvvv in raw_vvvv_values:
                            raw_b = 1 - b
                            byte1 = 0xC0 | (raw_b << 5) | 0x10 | map_code
                            byte2 = (w_value << 7) | (raw_vvvv << 3) | pp
                            byte3 = (raw_e << 7) | (sss << 4) | 0x08 | (kkk & 7)
                            append_plan(bytes([0x62, byte1, byte2, byte3]))
        return plans

    return []


def generate_witness_variants(
    candidate: LeafCandidate,
    encoding_info: EncodingInfo,
    level: int = 0,
    explore_widths: bool = False,
) -> list[bytes]:
    if candidate.encoding in ("LEGACY", "3DNOW"):
        prefix_plans = _legacy_prefix_plans(candidate, explore_widths)
    else:
        prefix_plans = _vector_prefix_plans(candidate, level, explore_widths)
    if not prefix_plans:
        return []
    opcodes = bytes(candidate.opcodes)
    variants: list[bytes] = []
    seen: set[bytes] = set()
    for prefix, has67 in prefix_plans:
        for modrm in _modrm_variants(candidate, encoding_info, has67, level):
            if candidate.encoding == "3DNOW":
                # 3DNow! is encoded as 0F 0F /r <opcode>.  The tree path names
                # the trailing opcode byte, while the decoder initially walks
                # the fixed 0x0C placeholder branch.
                if len(candidate.opcodes) != 3:
                    continue
                base_opcodes = bytes(candidate.opcodes[:-1])
                actual_opcode = candidate.opcodes[-1]
                disp = _displacement_length(
                    modrm, encoding_info, has67, candidate.mode)
                raw = (prefix + base_opcodes + modrm + bytes(disp)
                       + bytes([actual_opcode]))
            else:
                raw = prefix + opcodes + modrm
            if len(raw) > MAX_INSTRUCTION_LENGTH:
                continue
            witness = raw + bytes(MAX_INSTRUCTION_LENGTH - len(raw))
            if witness not in seen:
                seen.add(witness)
                variants.append(witness)
    return variants
