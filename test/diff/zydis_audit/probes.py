"""Negative probe generation and classification helpers."""

from __future__ import annotations

from typing import Any


def _form_probe_id(form_key: str, kind: str, suffix: str) -> str:
    return f"{form_key}|{kind}|{suffix}"


def reserved_selector_candidates(record: dict[str, Any]) -> list[dict[str, Any]]:
    reference = record.get("reference", {})
    offset = int(reference.get("modrm_offset", 0))
    witness = bytes(record["witness_bytes"])
    if offset <= 0 or offset >= len(witness):
        return []
    modrm = witness[offset]
    original_reg = (modrm >> 3) & 7
    candidates = []
    for reg in range(8):
        if reg == original_reg:
            continue
        changed = bytearray(witness)
        changed[offset] = (modrm & ~0x38) | (reg << 3)
        candidates.append({
            "probe_id": _form_probe_id(record["form_key"], "reserved-selector",
                                       f"reg{reg}"),
            "kind": "reserved-selector",
            "mode": record["mode"],
            "mode_id": record.get("mode_id", str(record["mode"])),
            "bytes": bytes(changed),
            "form_key": record["form_key"],
            "selector_reg": reg,
        })
    return candidates


def truncation_candidate(record: dict[str, Any]) -> dict[str, Any] | None:
    reference = record.get("reference", {})
    length = int(reference.get("length", 0))
    witness = bytes(record["witness_bytes"])
    if length <= 0 or length > len(witness):
        return None
    return {
        "probe_id": _form_probe_id(record["form_key"], "truncation", "last-byte"),
        "kind": "truncation",
        "mode": record["mode"],
        "mode_id": record.get("mode_id", str(record["mode"])),
        "bytes": witness[:length - 1],
        "form_key": record["form_key"],
    }


def boundary_candidates(mode: int, mode_id: str) -> list[dict[str, Any]]:
    """Fixed probes around the architectural 15-byte instruction limit."""
    return [
        {
            "probe_id": f"boundary|{mode_id}|15-bytes",
            "kind": "boundary-15",
            "mode": mode,
            "mode_id": mode_id,
            "bytes": bytes([0x66] * 14 + [0x90]),
            "form_key": None,
        },
        {
            "probe_id": f"boundary|{mode_id}|16-bytes",
            "kind": "boundary-16",
            "mode": mode,
            "mode_id": mode_id,
            "bytes": bytes([0x66] * 15 + [0x90]),
            "form_key": None,
        },
        {
            "probe_id": f"boundary|{mode_id}|truncated",
            "kind": "boundary-truncated",
            "mode": mode,
            "mode_id": mode_id,
            "bytes": bytes([0x66] * 14),
            "form_key": None,
        },
    ]


def candidate_probes_for_forms(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    for record in sorted(records, key=lambda item: item["form_key"]):
        candidates.extend(reserved_selector_candidates(record))
        truncation = truncation_candidate(record)
        if truncation is not None:
            candidates.append(truncation)
    return candidates


def select_negative_probes(
    candidates: list[dict[str, Any]],
    reference_results: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Keep reference-rejected probes; keep one selector probe per form."""
    selected: list[dict[str, Any]] = []
    selector_seen: set[str] = set()
    for candidate in candidates:
        reference = reference_results.get(candidate["probe_id"])
        if reference is None or reference.get("status") == "OK":
            continue
        if candidate["kind"] == "reserved-selector":
            form_key = candidate.get("form_key")
            if form_key in selector_seen:
                continue
            selector_seen.add(form_key)
        selected.append({**candidate, "reference": reference})
    return selected
