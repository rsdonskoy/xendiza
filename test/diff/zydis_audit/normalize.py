"""Versioned normalization for comparing Xendiza and Zydis results."""

from __future__ import annotations

import re
from typing import Any


NORMALIZATION_VERSION = 2

R8_REGISTERS = {
    "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh",
    "spl", "bpl", "sil", "dil",
    "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b",
}
R16_REGISTERS = {
    "ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
    "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w",
}
R32_REGISTERS = {
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
    "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
}
R64_REGISTERS = {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8_reg", "r9_reg", "r10_reg", "r11_reg",
    "r12_reg", "r13_reg", "r14_reg", "r15_reg",
}
SEGMENT_REGISTERS = {"es", "cs", "ss", "ds", "fs", "gs"}
CONTROL_REGISTERS = {"cr0", "cr2", "cr3", "cr4"}
DEBUG_REGISTERS = {"dr0", "dr1", "dr2", "dr3", "dr6", "dr7"}

MNEMONIC_ALIASES = {
    "JE": "JZ",
    "JNE": "JNZ",
    "JC": "JB",
    "JNC": "JAE",
    "JNAE": "JB",
    "JNB": "JAE",
    "JNA": "JBE",
    "JNBE": "JA",
    "JNGE": "JL",
    "JNL": "JGE",
    "JNG": "JLE",
    "JNLE": "JG",
    "JPE": "JP",
    "JPO": "JNP",
    "SAL": "SHL",
    "FWAIT": "WAIT",
    "XLATB": "XLAT",
    "REPE": "REPZ",
    "REPNE": "REPNZ",
}

for _cc in ("O", "NO", "B", "AE", "Z", "NZ", "BE", "A",
            "S", "NS", "P", "NP", "L", "GE", "LE", "G"):
    _aliases = {
        "Z": ("E", "Z"),
        "NZ": ("NE", "NZ"),
        "B": ("C", "NAE", "B"),
        "AE": ("NC", "NB", "AE"),
        "BE": ("NA", "BE"),
        "A": ("NBE", "A"),
        "L": ("NGE", "L"),
        "GE": ("NL", "GE"),
        "LE": ("NG", "LE"),
        "G": ("NLE", "G"),
        "P": ("PE", "P"),
        "NP": ("PO", "NP"),
        "O": ("O",),
        "NO": ("NO",),
        "S": ("S",),
        "NS": ("NS",),
    }[_cc]
    if _cc in _aliases:
        for _name in _aliases:
            MNEMONIC_ALIASES[f"CMOV{_name}"] = f"CMOV{_cc}"
            MNEMONIC_ALIASES[f"SET{_name}"] = f"SET{_cc}"
            MNEMONIC_ALIASES[f"J{_name}"] = f"J{_cc}"


def normalize_mnemonic(name: str, source: str) -> tuple[str, bool]:
    """Return (canonical mnemonic, mapped)."""
    text = (name or "").strip().upper()
    if not text or text.startswith("-"):
        return "", True
    unmapped = text.startswith("ID_") or text.startswith("OPCODE_")
    text = MNEMONIC_ALIASES.get(text, text)
    return text, not unmapped


def normalize_reference_operand(raw: str) -> tuple[str, bool]:
    if ":" not in raw:
        return f"unmapped:{raw}", False
    fields = raw.split(":")
    kind = fields[0]
    if kind == "reg" and len(fields) >= 4:
        regclass, width = fields[1], fields[2]
        if regclass in ("GPR8", "GPR16", "GPR32", "GPR64",
                        "XMM", "YMM", "ZMM", "MMX"):
            return f"reg:{width}", True
        if regclass == "X87":
            return "x87:any", True
        if regclass == "SEGMENT":
            return "sreg:any", True
        if regclass == "CONTROL":
            return "creg:any", True
        if regclass == "DEBUG":
            return "dreg:any", True
        if regclass == "MASK":
            return f"mask:{width}", True
        if regclass in ("TMM", "TEST", "TABLE", "BOUND"):
            return f"{regclass.lower()}:{width}", True
        if regclass in ("FLAGS", "IP"):
            return f"{regclass.lower()}:any", True
        return f"unmapped:{raw}", False
    if kind == "mem" and len(fields) >= 3:
        memtype, width = fields[1], fields[2]
        width_text = "any" if width == "0" else width
        token = f"mem:{width_text}"
        if memtype == "VSIB":
            token += ":vsib"
        elif memtype not in ("MEM", "AGEN", "MIB", "INVALID"):
            return f"unmapped:{raw}", False
        return token, True
    if kind == "ptr" and len(fields) >= 2:
        width = fields[1]
        return (f"ptr:{width}", True) if width.isdigit() else (f"unmapped:{raw}", False)
    if kind == "imm" and len(fields) >= 3:
        width, rel = fields[1], fields[2]
        if not width.isdigit():
            return f"unmapped:{raw}", False
        if rel == "rel":
            return f"rel:{width}", True
        if rel == "abs":
            return f"imm:{width}", True
        return f"unmapped:{raw}", False
    if kind == "?":
        return "unused", True
    return f"unmapped:{raw}", False


_SEGMENT_MEMORY = re.compile(
    r"^(?:es|cs|ss|ds|fs|gs)_(m|moffs)(\d+)$"
)


def normalize_xendiza_operand(raw: str) -> tuple[str, bool]:
    text = (raw or "").strip()
    if not text:
        return "", True
    if text in R8_REGISTERS or text == "r8":
        return "reg:8", True
    if text in R16_REGISTERS or text == "r16":
        return "reg:16", True
    if text in R32_REGISTERS or text == "r32":
        return "reg:32", True
    if text in R64_REGISTERS or text == "r64":
        return "reg:64", True
    if text == "xmm":
        return "reg:128", True
    if text == "ymm":
        return "reg:256", True
    if text in SEGMENT_REGISTERS or text == "sreg":
        return "sreg:any", True
    if text in CONTROL_REGISTERS or text == "creg":
        return "creg:any", True
    if text in DEBUG_REGISTERS or text == "dr":
        return "dreg:any", True
    if text in ("st0", "sti"):
        return "x87:any", True
    if text == "noopr" or text == "invalid":
        return f"unmapped:{text}", False
    if text == "lit1":
        return "imm:any", True
    if text == "m":
        return "mem:any", True
    if text == "m32_vsib":
        return "mem:32:vsib", True
    if text == "m64_vsib":
        return "mem:64:vsib", True
    if text == "m128_vsib":
        return "mem:128:vsib", True
    if text == "m256_vsib":
        return "mem:256:vsib", True
    if text == "m16_32":
        return "mem:48", True
    if text == "m16_64":
        return "mem:80", True
    if text == "ptr16_16":
        return "ptr:32", True
    if text == "ptr16_32":
        return "ptr:48", True
    if text == "m80fp":
        return "mem:80", True
    if text == "m32fp":
        return "mem:32", True
    if text == "m64fp":
        return "mem:64", True
    match = _SEGMENT_MEMORY.fullmatch(text)
    if match:
        return f"mem:{match.group(2)}", True
    for prefix in ("rm", "imm", "rel", "moffs", "m", "stack_m"):
        if text.startswith(prefix):
            suffix = text[len(prefix):]
            if suffix.isdigit():
                kind = "rm" if prefix == "rm" else (
                    "imm" if prefix == "imm" else
                    "rel" if prefix == "rel" else "mem")
                return f"{kind}:{suffix}", True
    if text.startswith("OP_"):
        return f"unmapped:{text}", False
    return f"unmapped:{text}", False


def normalize_xendiza_mnemonic(raw: str) -> tuple[str, bool]:
    return normalize_mnemonic(raw, "xendiza")


def normalize_reference_mnemonic(raw: str) -> tuple[str, bool]:
    return normalize_mnemonic(raw, "reference")


def _split_token(token: str) -> tuple[str, str, str]:
    fields = token.split(":")
    kind = fields[0] if fields else ""
    width = fields[1] if len(fields) > 1 else ""
    extra = ":".join(fields[2:]) if len(fields) > 2 else ""
    return kind, width, extra


def operands_match(reference: str, actual: str) -> bool:
    if reference == actual:
        return True
    ref_kind, ref_width, ref_extra = _split_token(reference)
    act_kind, act_width, act_extra = _split_token(actual)
    if act_kind == "rm" and ref_kind in ("reg", "mem") and act_width == ref_width:
        return ref_extra in ("", "vsib")
    if act_kind == "mem" and act_width == "any" and ref_kind == "mem":
        return True
    if act_kind == "imm" and act_width == "any" and ref_kind == "imm":
        return True
    return False


def compare_operands(
    reference: list[str],
    actual: list[str],
) -> list[str]:
    fields: list[str] = []
    if len(reference) != len(actual):
        fields.append("operand_count")
    for index, (ref_raw, act_raw) in enumerate(zip(reference, actual)):
        ref_token, ref_mapped = normalize_reference_operand(ref_raw)
        act_token, act_mapped = normalize_xendiza_operand(act_raw)
        if not ref_mapped:
            fields.append(f"operand[{index}]:unmapped-reference")
        if not act_mapped:
            fields.append(f"operand[{index}]:unmapped-xendiza")
        if not ref_mapped or not act_mapped:
            if ref_token != act_token:
                fields.append(
                    f"operand[{index}]:{ref_token}!={act_token}")
            continue
        if not operands_match(ref_token, act_token):
            fields.append(f"operand[{index}]:{ref_token}!={act_token}")
    return fields


def compare_instruction(
    reference: dict[str, Any],
    actual: dict[str, Any],
) -> list[str]:
    """Return ordered affected-field descriptions (empty means match)."""
    fields: list[str] = []
    if not actual.get("ok"):
        fields.append("validity")
        return fields
    if reference.get("length") != actual.get("length"):
        fields.append(f"length:{reference.get('length')}!={actual.get('length')}")
    ref_mnemonic, ref_mapped = normalize_reference_mnemonic(
        str(reference.get("mnemonic", "")))
    act_mnemonic, act_mapped = normalize_xendiza_mnemonic(
        str(actual.get("mnemonic", "")))
    if not ref_mapped:
        fields.append("mnemonic:unmapped-reference")
    if not act_mapped:
        fields.append("mnemonic:unmapped-xendiza")
    if ref_mnemonic != act_mnemonic:
        fields.append(f"mnemonic:{ref_mnemonic}!={act_mnemonic}")
    fields.extend(compare_operands(
        list(reference.get("operands", [])),
        list(actual.get("operands", [])),
    ))
    return fields


def reference_operand_form(reference: dict[str, Any]) -> str:
    """Canonical resolved operand-form suffix used in form keys."""
    tokens: list[str] = []
    for raw in reference.get("operands", []):
        token, mapped = normalize_reference_operand(raw)
        tokens.append(token if mapped else f"unmapped:{raw}")
    return ",".join(tokens)
