"""Outcome classification for forms and negative probes."""

from __future__ import annotations

from typing import Any

from .normalize import compare_instruction

FORM_OUTCOMES = (
    "unresolved",
    "api-divergence",
    "unrepresentable",
    "missing",
    "mismatch",
    "matched",
)

MAX_ABI_OPERANDS = 3

NEW_COMPARE_FIELDS = (
    "raw", "valid", "length", "error", "isa", "is_full", "is_isa_only",
    "opcode", "identity", "operand_count", "operands", "operand_tokens",
)
OLD_COMPARE_FIELDS = (
    "raw", "valid", "length", "error", "opcode",
    "operand_count", "operands", "mnemonic",
)


def xendiza_accepts(actual: dict[str, Any]) -> bool:
    return bool(actual.get("valid", actual.get("ok"))) and actual.get("error", 0) == 0


def api_results_agree(
    c_result: dict[str, Any],
    cpp_result: dict[str, Any],
) -> bool:
    fields = (NEW_COMPARE_FIELDS if "isa" in c_result or "isa" in cpp_result
              else OLD_COMPARE_FIELDS)
    return all(
        c_result.get(field) == cpp_result.get(field)
        for field in fields
    )


def classify_form(
    reference: dict[str, Any],
    c_result: dict[str, Any],
    cpp_result: dict[str, Any],
    unresolved_reason: str | None = None,
    expected: dict[str, Any] | None = None,
    cpp_bytes_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Classify a candidate form using the documented outcome precedence."""
    if unresolved_reason is not None:
        return {
            "outcome": "unresolved",
            "reasons": [unresolved_reason],
            "fields": [],
        }
    if reference.get("status") != "OK":
        return {
            "outcome": "unresolved",
            "reasons": [f"reference-status:{reference.get('status')}"],
            "fields": [],
        }
    if (not api_results_agree(c_result, cpp_result)
            or (cpp_bytes_result is not None
                and not api_results_agree(c_result, cpp_bytes_result))):
        return {
            "outcome": "api-divergence",
            "reasons": ["C and C++ public APIs disagree across the three entry points"],
            "fields": ["api-divergence"],
        }
    if expected is not None:
        return _classify_tiered(cpp_result, expected)
    visible = int(reference.get("visible", 0))
    if visible > MAX_ABI_OPERANDS:
        return {
            "outcome": "unrepresentable",
            "reasons": [
                f"reference has {visible} visible operands; "
                f"ABI exposes {MAX_ABI_OPERANDS} slots",
            ],
            "fields": ["abi-operand-capacity"],
        }
    if not xendiza_accepts(cpp_result):
        return {
            "outcome": "missing",
            "reasons": [f"xendiza rejects valid reference input "
                        f"(length={cpp_result.get('length')})"],
            "fields": ["validity"],
        }
    actual = dict(cpp_result)
    actual["mnemonic"] = cpp_result.get("mnemonic", "")
    fields = compare_instruction(reference, actual)
    if fields:
        return {
            "outcome": "mismatch",
            "reasons": ["normalized decode fields differ"],
            "fields": fields,
        }
    return {
        "outcome": "matched",
        "reasons": [],
        "fields": [],
    }


def _classify_tiered(
    actual: dict[str, Any],
    expected: dict[str, Any],
) -> dict[str, Any]:
    """Compare the public result against independently derived expectations."""
    if not xendiza_accepts(actual):
        return {
            "outcome": "missing",
            "reasons": ["xendiza rejects a form accepted by the reference"],
            "fields": ["validity"],
        }
    fields: list[str] = []
    if actual.get("length") != expected.get("length"):
        fields.append("length")
    if actual.get("isa") != expected.get("isa"):
        fields.append("isa")
    expected_tier = expected.get("tier")
    actual_tier = ("full" if actual.get("is_full")
                   else "isa-only" if actual.get("is_isa_only") else "none")
    if actual_tier != expected_tier:
        fields.append("tier")
    if actual.get("is_full") != (actual_tier == "full"):
        fields.append("tier-accessor")
    if actual.get("is_isa_only") != (actual_tier == "isa-only"):
        fields.append("tier-accessor")
    if expected_tier == "full":
        if actual.get("opcode") != expected.get("opcode"):
            fields.append("opcode")
        operands = expected.get("operands", [])
        if actual.get("operand_count") != len(operands):
            fields.append("operand_count")
        actual_tokens = actual.get("operand_tokens", [])
        count = int(actual.get("operand_count", 0))
        if actual_tokens[:count] != list(operands):
            fields.append("operands")
        if (
            int(actual.get("identity", 0)) != int(actual.get("raw", 0)) >> 16
            or int(actual.get("identity", 0)) & 0xFFFF
            != int(expected.get("opcode", 0))
            or int(actual.get("identity", 0)) >> 46 != len(operands)
        ):
            fields.append("identity")
    else:
        if actual.get("opcode") != 0:
            fields.append("opcode")
        if actual.get("operand_count") != 0:
            fields.append("operand_count")
        if actual.get("identity") != 0:
            fields.append("identity")
        if actual.get("raw", 0) >> 16 != 0:
            fields.append("high-48-bits")
    if fields:
        return {
            "outcome": "mismatch",
            "reasons": ["public tiered result differs from derived reference fields"],
            "fields": fields,
        }
    return {"outcome": "matched", "reasons": [], "fields": []}


def classify_probe(
    reference: dict[str, Any],
    c_result: dict[str, Any],
    cpp_result: dict[str, Any],
    cpp_bytes_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Classify a generated negative probe (reference must reject it)."""
    if reference.get("status") == "OK":
        raise ValueError("negative probe must be rejected by the reference decoder")
    api_divergent = (not api_results_agree(c_result, cpp_result)
                     or (cpp_bytes_result is not None
                         and not api_results_agree(c_result, cpp_bytes_result)))
    any_accepted = xendiza_accepts(c_result) or xendiza_accepts(cpp_result)
    expected_error = expected_error_for_status(reference.get("status"))
    if any_accepted:
        outcome = "api-divergence" if api_divergent else "false-acceptance"
    elif api_divergent:
        outcome = "api-divergence"
    elif expected_error is not None and any(
            result.get("error") != expected_error
            for result in ([c_result, cpp_result]
                           + ([cpp_bytes_result] if cpp_bytes_result else []))):
        outcome = "error-mismatch"
    elif any(
            not rejected_fields_clean(result)
            for result in ([c_result, cpp_result]
                           + ([cpp_bytes_result] if cpp_bytes_result else []))):
        outcome = "leaked-success-fields"
    else:
        outcome = "rejected"
    return {
        "outcome": outcome,
        "reference_status": reference.get("status"),
        "api_divergent": api_divergent,
        "false_acceptance": any_accepted,
        "expected_error": expected_error,
        "error_mismatch": outcome == "error-mismatch",
        "leaked_success_fields": outcome == "leaked-success-fields",
    }


def rejected_fields_clean(actual: dict[str, Any]) -> bool:
    """Check that a rejected result leaks no success fields or operands."""
    error = int(actual.get("error", 0))
    if xendiza_accepts(actual):
        return True
    if "isa" not in actual:
        return True
    probes = actual.get("operand_probes", [])
    return (
        bool(actual.get("raw") == (error << 8))
        and not actual.get("valid")
        and int(actual.get("length", 0)) == 0
        and int(actual.get("isa", 0)) == 0
        and not actual.get("is_full")
        and not actual.get("is_isa_only")
        and int(actual.get("opcode", 0)) == 0
        and int(actual.get("identity", 0)) == 0
        and int(actual.get("operand_count", 0)) == 0
        and all(int(probe) == 0xFFFF for probe in probes)
    )


def expected_error_for_status(status: Any) -> int | None:
    """Map a reference rejection class onto the public error byte."""
    if status == "NO_MORE_DATA":
        return 0xE1
    if status == "OK":
        return 0
    if isinstance(status, str) and status:
        return 0xE2
    return None
