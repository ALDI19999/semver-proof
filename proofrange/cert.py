"""Certificate construction. Deterministic JSON: sorted keys, no timestamps,
so the same input always produces byte-identical evidence."""

from __future__ import annotations

import hashlib
import json

from .ranges import parse_range
from .version import (
    MAX_INPUT_BYTES,
    Rejection,
    excerpt,
    gate_bytes,
    parse_version,
    position_dict,
    too_large_rejection,
)

CERT_VERSION = 1


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def streamed_certificate(kind, prefix: bytes, total: int, digest: str) -> dict:
    """Certificate for a streamed input: only a bounded prefix was kept,
    but total/digest describe the whole stream (never a truncation).
    Within the gate the prefix is the whole input."""
    if total <= MAX_INPUT_BYTES:
        return (version_certificate(prefix) if kind == "version"
                else range_certificate(prefix))
    text = prefix[:MAX_INPUT_BYTES].decode("utf-8", "replace")
    rejection = too_large_rejection(prefix, total)
    position = position_dict(text, rejection.scalar_start, rejection.scalar_end)
    if rejection.byte_start is not None:
        position["byte_offset"] = rejection.byte_start
        position["byte_end"] = rejection.byte_end
    return {
        "cert_version": CERT_VERSION,
        "kind": kind,
        "input_sha256": digest,
        "verdict": "rejected",
        "rule_id": rejection.rule_id,
        "message": rejection.message,
        "expected": rejection.expected,
        "position": position,
        "excerpt": excerpt(text, rejection.scalar_start, rejection.scalar_end),
    }


def _rejection_cert(kind, data, text, rejection: Rejection):
    position = position_dict(text, rejection.scalar_start, rejection.scalar_end)
    if rejection.byte_start is not None:
        position["byte_offset"] = rejection.byte_start
        position["byte_end"] = rejection.byte_end
    return {
        "cert_version": CERT_VERSION,
        "kind": kind,
        "input_sha256": _sha(data),
        "verdict": "rejected",
        "rule_id": rejection.rule_id,
        "message": rejection.message,
        "expected": rejection.expected,
        "position": position,
        "excerpt": excerpt(text, rejection.scalar_start, rejection.scalar_end),
    }


def _gate_or_cert(kind, data):
    """Returns (text, None) or (partial_text, rejection_certificate)."""
    try:
        return gate_bytes(data), None
    except Rejection as rejection:
        # Recover a best-effort text for positions/excerpt without trusting it.
        text = data[:4096].decode("utf-8", "replace")
        return text, _rejection_cert(kind, data, text, rejection)


def version_certificate(data: bytes) -> dict:
    text, cert = _gate_or_cert("version", data)
    if cert is not None:
        return cert
    try:
        version = parse_version(text)
    except Rejection as rejection:
        return _rejection_cert("version", data, text, rejection)
    return {
        "cert_version": CERT_VERSION,
        "kind": "version",
        "input_sha256": _sha(data),
        "verdict": "accepted",
        "version": version.to_dict(),
        "rules_fired": [
            "core_three_numeric_components",
            "no_leading_zeros_in_core",
            "prerelease_identifiers_valid",
            "build_identifiers_valid",
            "build_ignored_for_precedence",
        ],
    }


def _range_body(range_obj):
    alternatives = []
    for alternative in range_obj.alternatives:
        alternatives.append(
            {
                "comparators": [comp.to_dict() for comp in alternative.comparators],
                "gate_tuples": alternative.gate_tuples,
                "algebra": alternative.algebra(),
            }
        )
    return {"alternatives": alternatives}


def range_certificate(data: bytes) -> dict:
    text, cert = _gate_or_cert("range", data)
    if cert is not None:
        return cert
    try:
        range_obj = parse_range(text)
    except Rejection as rejection:
        return _rejection_cert("range", data, text, rejection)
    body = _range_body(range_obj)
    body.update(
        {
            "cert_version": CERT_VERSION,
            "kind": "range",
            "input_sha256": _sha(data),
            "verdict": "accepted",
        }
    )
    return body


def satisfies_certificate(version_data: bytes, range_data: bytes) -> dict:
    combined = version_data + b"\n" + range_data
    base = {
        "cert_version": CERT_VERSION,
        "kind": "satisfies",
        "input_sha256": _sha(combined),
    }
    version_cert = version_certificate(version_data)
    if version_cert["verdict"] != "accepted":
        base.update(
            {
                "verdict": "rejected",
                "rejected_part": "version",
                "version_certificate": version_cert,
            }
        )
        return base
    range_cert = range_certificate(range_data)
    if range_cert["verdict"] != "accepted":
        base.update(
            {
                "verdict": "rejected",
                "rejected_part": "range",
                "range_certificate": range_cert,
            }
        )
        return base
    version = parse_version(version_data.decode("utf-8"))
    range_obj = parse_range(range_data.decode("utf-8"))
    satisfied, traces = range_obj.evaluate(version)
    base.update(
        {
            "verdict": "satisfies" if satisfied else "does_not_satisfy",
            "version": version.to_dict(),
            "alternatives": _range_body(range_obj)["alternatives"],
            "trace": traces,
        }
    )
    return base


def to_json(cert: dict) -> str:
    return json.dumps(cert, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
