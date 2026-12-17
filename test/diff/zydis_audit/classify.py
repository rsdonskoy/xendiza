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

MAX_ABI_OPERANDS = 5


def xendiza_accepts(actual: dict[str, Any]) -> bool:
    return bool(actual.get("valid", actual.get("ok"))) and actual.get("error", 0) == 0


def api_results_agree(
    c_result: dict[str, Any],
    cpp_result: dict[str, Any],
) -> bool:
    return all(
        c_result.get(field) == cpp_result.get(field)
        for field in (
            "raw", "valid", "length", "error", "opcode",
            "operand_count", "operands", "mnemonic",
        )
    )


def classify_form(
    reference: dict[str, Any],
    c_result: dict[str, Any],
    cpp_result: dict[str, Any],
    unresolved_reason: str | None = None,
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
    if not api_results_agree(c_result, cpp_result):
        return {
            "outcome": "api-divergence",
            "reasons": ["C and C++ public APIs disagree"],
            "fields": ["api-divergence"],
        }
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


def classify_probe(
    reference: dict[str, Any],
    c_result: dict[str, Any],
    cpp_result: dict[str, Any],
) -> dict[str, Any]:
    """Classify a generated negative probe (reference must reject it)."""
    if reference.get("status") == "OK":
        raise ValueError("negative probe must be rejected by the reference decoder")
    api_divergent = not api_results_agree(c_result, cpp_result)
    any_accepted = xendiza_accepts(c_result) or xendiza_accepts(cpp_result)
    if any_accepted:
        outcome = "api-divergence" if api_divergent else "false-acceptance"
    else:
        outcome = "api-divergence" if api_divergent else "rejected"
    return {
        "outcome": outcome,
        "reference_status": reference.get("status"),
        "api_divergent": api_divergent,
        "false_acceptance": any_accepted,
    }
