"""Independent certificate verifier.

This module deliberately imports nothing from the parser modules. It
re-derives every verdict from the certificate's structured claims using its
own ordering, its own desugaring table, interval arithmetic for satisfaction,
and per-rule witness predicates for rejections. A certificate that lies —
flipped verdict, moved position, altered bound, invented rule — fails here
even if it is well-formed JSON.
"""

from __future__ import annotations

import hashlib

_KNOWN_RULES = {
    "input_too_large", "invalid_utf8", "bom_not_allowed",
    "bidi_control_character", "zero_width_character", "control_character",
    "empty_input", "whitespace_not_allowed", "empty_core_component",
    "missing_core_component", "expected_digit", "expected_dot",
    "leading_zero_core", "leading_zero_prerelease", "number_too_large",
    "identifier_too_long", "too_many_identifiers",
    "empty_prerelease_identifier", "empty_build_identifier",
    "too_many_core_components", "invalid_character", "build_in_range",
    "invalid_comparator", "wildcard_before_number",
    "wildcard_major_not_allowed", "prerelease_needs_full_version",
    "empty_alternative", "single_pipe", "dangling_operator",
    "dangling_hyphen", "wildcard_in_hyphen_range",
    "too_many_alternatives", "too_many_comparators",
}


class _Checks:
    def __init__(self):
        self.items = []

    def add(self, name, ok, detail=""):
        self.items.append({"check": name, "ok": bool(ok), "detail": detail})
        return bool(ok)

    @property
    def valid(self):
        return all(item["ok"] for item in self.items)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _text_of(data):
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data[:4096].decode("utf-8", "replace")


def _compare(a, b):
    """Precedence on plain dicts/tuples, re-implemented from SemVer s11."""
    for key in ("major", "minor", "patch"):
        if a[key] != b[key]:
            return -1 if a[key] < b[key] else 1
    pre_a, pre_b = a.get("prerelease") or [], b.get("prerelease") or []
    if not pre_a and not pre_b:
        return 0
    if not pre_a:
        return 1
    if not pre_b:
        return -1
    for left, right in zip(pre_a, pre_b):
        if left == right:
            continue
        if left.isdigit() and right.isdigit():
            return -1 if int(left) < int(right) else 1
        if left.isdigit():
            return -1
        if right.isdigit():
            return 1
        return -1 if left < right else 1
    if len(pre_a) == len(pre_b):
        return 0
    return -1 if len(pre_a) < len(pre_b) else 1


def _version_dict(major, minor, patch, prerelease=()):
    return {
        "major": major,
        "minor": minor,
        "patch": patch,
        "prerelease": list(prerelease),
        "build": [],
        "canonical": _canonical(major, minor, patch, prerelease, ()),
    }


def _canonical(major, minor, patch, prerelease, build):
    text = f"{major}.{minor}.{patch}"
    if prerelease:
        text += "-" + ".".join(prerelease)
    if build:
        text += "+" + ".".join(build)
    return text


def _desugar(op, partial, prerelease):
    """Own copy of the SPEC section 4 table, from structured fields only."""
    major, minor, patch = partial
    if major is None:
        return [(">=", _version_dict(0, 0, 0))]
    base = _version_dict(major, minor or 0, patch or 0, prerelease)
    if op == "^":
        if major > 0 or minor is None:
            upper = _version_dict(major + 1, 0, 0, ("0",))
        elif minor > 0 or patch is None:
            upper = _version_dict(0, minor + 1, 0, ("0",))
        else:
            upper = _version_dict(0, 0, patch + 1, ("0",))
        return [(">=", base), ("<", upper)]
    if op == "~":
        if minor is None:
            upper = _version_dict(major + 1, 0, 0, ("0",))
        else:
            upper = _version_dict(major, minor + 1, 0, ("0",))
        return [(">=", base), ("<", upper)]
    if minor is not None and patch is not None:
        return [("=" if op in ("", "=") else op, base)]
    low = _version_dict(major, minor or 0, 0)
    if minor is None:
        high = _version_dict(major + 1, 0, 0, ("0",))
    else:
        high = _version_dict(major, minor + 1, 0, ("0",))
    table = {
        "": [(">=", low), ("<", high)],
        "=": [(">=", low), ("<", high)],
        ">=": [(">=", low)],
        ">": [(">=", _version_dict(high["major"], high["minor"], high["patch"]))],
        "<": [("<", _version_dict(low["major"], low["minor"], low["patch"], ("0",)))],
        "<=": [("<", high)],
    }
    return table[op]


def _hyphen_bounds(partial, prerelease, upper_partial, upper_prerelease):
    bounds = [(">=", _version_dict(partial[0], partial[1] or 0, partial[2] or 0, prerelease))]
    if upper_partial[1] is not None and upper_partial[2] is not None:
        bounds.append(
            ("<=", _version_dict(upper_partial[0], upper_partial[1], upper_partial[2], upper_prerelease))
        )
    elif upper_partial[1] is None:
        bounds.append(("<", _version_dict(upper_partial[0] + 1, 0, 0, ("0",))))
    else:
        bounds.append(("<", _version_dict(upper_partial[0], upper_partial[1] + 1, 0, ("0",))))
    return bounds


def _bound_key(bound):
    version = bound["version"]
    return (bound["op"], version["major"], version["minor"], version["patch"],
            tuple(version.get("prerelease") or ()))


def _expected_bounds(comparator):
    if comparator.get("kind") == "hyphen":
        return _hyphen_bounds(
            comparator["partial"],
            comparator.get("prerelease") or (),
            comparator["hyphen_upper"],
            comparator.get("hyphen_upper_prerelease") or (),
        )
    return _desugar(
        comparator.get("op", ""),
        comparator["partial"],
        comparator.get("prerelease") or (),
    )


def _check_alternatives(checks, text, alternatives):
    """Returns list of (bounds, gate_tuples) re-derived, or None on failure."""
    derived = []
    if not isinstance(alternatives, list) or not alternatives:
        checks.add("alternatives_present", False, "no alternatives in certificate")
        return None
    for alt_index, alternative in enumerate(alternatives):
        bounds = []
        gate = []
        for comparator in alternative.get("comparators", []):
            span = comparator.get("span", {})
            start, end = span.get("scalar_index"), span.get("scalar_end")
            source_ok = (
                isinstance(start, int)
                and isinstance(end, int)
                and 0 <= start <= end <= len(text)
                and text[start:end] == comparator.get("source")
            )
            checks.add(
                f"alternative_{alt_index}_comparator_source_at_span",
                source_ok,
                f"source {comparator.get('source')!r} at span {start}:{end}",
            )
            try:
                expected = _expected_bounds(comparator)
            except Exception as err:  # malformed structured claims
                checks.add(f"alternative_{alt_index}_desugar", False, str(err))
                return None
            claimed = [_bound_key(bound) for bound in comparator.get("bounds", [])]
            wanted = [
                (op, v["major"], v["minor"], v["patch"], tuple(v["prerelease"]))
                for op, v in expected
            ]
            checks.add(
                f"alternative_{alt_index}_bounds_match_desugaring",
                claimed == wanted,
                f"claimed {claimed} vs re-derived {wanted}",
            )
            bounds.extend(comparator.get("bounds", []))
            # gate tuples re-derived from written prerelease tags
            if comparator.get("prerelease"):
                gate.append(list(comparator["partial"]))
            if comparator.get("kind") == "hyphen" and comparator.get(
                "hyphen_upper_prerelease"
            ):
                gate.append(list(comparator["hyphen_upper"]))
        claimed_gate = alternative.get("gate_tuples")
        checks.add(
            f"alternative_{alt_index}_gate_tuples",
            claimed_gate == gate,
            f"claimed {claimed_gate} vs re-derived {gate}",
        )
        _check_algebra(checks, alt_index, alternative, bounds, gate)
        derived.append((bounds, gate))
    return derived


def _satisfies_bounds(version, bounds, gate):
    for bound in bounds:
        result = _compare(version, bound["version"])
        holds = {
            "<": result < 0, "<=": result <= 0, ">": result > 0,
            ">=": result >= 0, "=": result == 0,
        }[bound["op"]]
        if not holds:
            return False
    if version.get("prerelease"):
        wanted = [version["major"], version["minor"], version["patch"]]
        if wanted not in gate:
            return False
    return True


def _parse_witness_version(text):
    """Verifier's own minimal version reader for algebra witnesses."""
    if not isinstance(text, str) or not text or len(text) > 256:
        return None
    core, dash, pre = text.partition("-")
    parts = core.split(".")
    if len(parts) != 3 or not all(part.isdigit() for part in parts):
        return None
    prerelease = pre.split(".") if dash else []
    if dash and (not pre or any(not ident for ident in prerelease)):
        return None
    return _version_dict(int(parts[0]), int(parts[1]), int(parts[2]), prerelease)


def _contradiction(bounds):
    lowers = [b for b in bounds if b["op"] in (">", ">=", "=")]
    uppers = [b for b in bounds if b["op"] in ("<", "<=", "=")]

    def strongest(items, want_max):
        best = None
        for bound in items:
            if best is None:
                best = bound
                continue
            result = _compare(bound["version"], best["version"])
            if result == 0:
                if bound["op"] in (">", "<") and best["op"] in (">=", "<=", "="):
                    best = bound
            elif (result > 0) == want_max:
                best = bound
        return best

    lower, upper = strongest(lowers, True), strongest(uppers, False)
    if lower is None or upper is None:
        return None
    result = _compare(lower["version"], upper["version"])
    if result > 0 or (result == 0 and (lower["op"] == ">" or upper["op"] == "<")):
        return lower, upper
    return None


def _bound_text(bound):
    version = bound["version"]
    return bound["op"] + _canonical(
        version["major"], version["minor"], version["patch"],
        version.get("prerelease") or (), (),
    )


def _check_algebra(checks, index, alternative, bounds, gate):
    algebra = alternative.get("algebra") or {}
    verdict = algebra.get("verdict")
    witness = algebra.get("witness") or {}
    contradiction = _contradiction(bounds)
    if verdict == "provably_empty":
        ok = contradiction is not None and witness.get("lower_bound") == _bound_text(
            contradiction[0]
        ) and witness.get("upper_bound") == _bound_text(contradiction[1])
        checks.add(f"alternative_{index}_algebra_empty_witness", ok,
                   f"witness {witness}")
    elif verdict == "provably_non_empty":
        version = _parse_witness_version(witness.get("version"))
        ok = version is not None and _satisfies_bounds(version, bounds, gate)
        checks.add(f"alternative_{index}_algebra_witness_satisfies", ok,
                   f"witness {witness.get('version')!r}")
        checks.add(f"alternative_{index}_algebra_no_contradiction",
                   contradiction is None)
    elif verdict == "unknown":
        checks.add(f"alternative_{index}_algebra_unknown_honest",
                   contradiction is None,
                   "unknown claimed but a contradiction pair exists"
                   if contradiction else "")
    else:
        checks.add(f"alternative_{index}_algebra_verdict_known", False,
                   f"verdict {verdict!r}")


def _check_version_claim(checks, text, claim):
    if not isinstance(claim, dict):
        checks.add("version_claim_present", False)
        return
    try:
        rebuilt = _canonical(
            claim["major"], claim["minor"], claim["patch"],
            claim.get("prerelease") or (), claim.get("build") or (),
        )
    except Exception as err:
        checks.add("version_claim_shape", False, str(err))
        return
    checks.add("version_reconstruction_equals_input", rebuilt == text,
               f"{rebuilt!r} vs input {text!r}")
    checks.add("version_canonical_field", claim.get("canonical") == rebuilt)
    ident_ok = all(
        ident
        and all(char.isascii() and (char.isalnum() or char == "-") for char in ident)
        for ident in list(claim.get("prerelease") or []) + list(claim.get("build") or [])
    )
    checks.add("version_identifiers_charset", ident_ok)
    leading_ok = all(
        not (ident.isdigit() and len(ident) > 1 and ident[0] == "0")
        for ident in claim.get("prerelease") or []
    )
    checks.add("version_no_leading_zero_prerelease", leading_ok)


def _rule_witness(rule, data, text, start, end):
    span = text[start:end] if 0 <= start <= end <= len(text) else None
    char = text[start] if 0 <= start < len(text) else ""
    if rule == "input_too_large":
        return len(data) > 4096
    if rule == "invalid_utf8":
        try:
            data.decode("utf-8")
            return False
        except UnicodeDecodeError as err:
            byte_at = len(text[:start].encode("utf-8", "replace"))
            return abs(byte_at - err.start) <= 3
    if rule == "bom_not_allowed":
        return text.startswith("\ufeff") and start == 0
    if rule == "bidi_control_character":
        return bool(char) and (0x202A <= ord(char) <= 0x202E or 0x2066 <= ord(char) <= 0x2069)
    if rule == "zero_width_character":
        return bool(char) and ord(char) in (0x200B, 0x200C, 0x200D, 0xFEFF)
    if rule == "control_character":
        return bool(char) and ((ord(char) < 0x20 and char != "\t") or ord(char) == 0x7F)
    if rule == "empty_input":
        return text == ""
    if rule == "whitespace_not_allowed":
        return char in (" ", "\t")
    if rule in ("leading_zero_core", "leading_zero_prerelease"):
        return bool(span) and span.isdigit() and len(span) > 1 and span[0] == "0"
    if rule == "number_too_large":
        return bool(span) and span.isdigit() and len(span) > 15
    if rule == "identifier_too_long":
        return span is not None and len(span) > 64
    if rule in ("empty_core_component", "empty_prerelease_identifier",
                "empty_build_identifier"):
        return (start >= len(text) or char in ".+- \t"
                or (start > 0 and text[start - 1] in ".+-"))
    if rule == "missing_core_component":
        return start >= len(text)
    if rule == "expected_digit":
        return bool(char) and char not in "0123456789"
    if rule == "expected_dot":
        return bool(char) and char != "."
    if rule == "too_many_core_components":
        return char == "." or (span is not None and "." in text[max(0, start - 1):end])
    if rule == "too_many_identifiers":
        return text.count(".") >= 32
    if rule == "too_many_alternatives":
        return text.count("||") + 1 > 16
    if rule == "too_many_comparators":
        return len(text.replace("||", " ").split()) > 64
    if rule == "single_pipe":
        if char != "|":
            return False
        lo = start
        while lo > 0 and text[lo - 1] == "|":
            lo -= 1
        hi = start
        while hi < len(text) and text[hi] == "|":
            hi += 1
        return (hi - lo) % 2 == 1
    if rule == "build_in_range":
        return char == "+"
    if rule == "invalid_character":
        # A digit or '.' would have continued the grammar, and whitespace
        # has its own rule; anything else here is genuinely unexpected.
        return bool(char) and char not in "0123456789. \t"
    if rule == "invalid_comparator":
        return bool(span) and not span.replace(".", "").isdigit()
    if rule == "wildcard_before_number":
        return bool(span) and span.isdigit() and any(c in text[:start] for c in "xX*")
    if rule == "wildcard_major_not_allowed":
        return bool(span) and span[0] in "^~" and any(c in span for c in "xX*")
    if rule == "prerelease_needs_full_version":
        return bool(span) and "-" in span
    if rule == "empty_alternative":
        segments = text.split("||")
        return any(segment.strip(" \t") == "" for segment in segments) or text.strip(" \t") == ""
    if rule == "dangling_operator":
        return span in ("<", "<=", ">", ">=", "=", "^", "~")
    if rule == "dangling_hyphen":
        return span == "-"
    if rule == "wildcard_in_hyphen_range":
        return bool(span) and " - " in span and any(c in span for c in "xX*")
    return False


def _check_rejection(checks, data, cert):
    text = _text_of(data)
    rule = cert.get("rule_id")
    checks.add("rule_id_known", rule in _KNOWN_RULES, f"rule {rule!r}")
    position = cert.get("position") or {}
    start, end = position.get("scalar_index"), position.get("scalar_end")
    shape_ok = (
        isinstance(start, int) and isinstance(end, int)
        and 0 <= start <= end <= len(text)
    )
    checks.add("position_shape", shape_ok, f"span {start}:{end} of {len(text)}")
    if not shape_ok:
        return
    byte_start = len(text[:start].encode("utf-8"))
    byte_end = byte_start + len(text[start:end].encode("utf-8"))
    checks.add(
        "position_byte_scalar_consistent",
        position.get("byte_offset") == byte_start
        and position.get("byte_end") == byte_end,
        f"claimed {position.get('byte_offset')}:{position.get('byte_end')} "
        f"vs recomputed {byte_start}:{byte_end}",
    )
    if rule in _KNOWN_RULES:
        checks.add(
            "rule_witness_at_position",
            _rule_witness(rule, data, text, start, end),
            f"rule {rule} at {start}:{end} span {text[start:end]!r}",
        )


def verify(kind, inputs, cert):
    """kind: version|range|satisfies. inputs: list of raw bytes (1 or 2).
    Returns {valid, checks:[...]}."""
    checks = _Checks()
    if not isinstance(cert, dict):
        checks.add("certificate_is_object", False)
        return {"valid": False, "checks": checks.items}
    checks.add("cert_version", cert.get("cert_version") == 1)
    checks.add("kind_matches", cert.get("kind") == kind,
               f"claimed {cert.get('kind')!r}")
    if kind == "satisfies":
        combined = inputs[0] + b"\n" + inputs[1]
        checks.add("input_hash", cert.get("input_sha256") == _sha(combined))
    else:
        checks.add("input_hash", cert.get("input_sha256") == _sha(inputs[0]))
    verdict = cert.get("verdict")

    if verdict == "rejected" and kind in ("version", "range"):
        _check_rejection(checks, inputs[0], cert)
    elif kind == "version" and verdict == "accepted":
        _check_version_claim(checks, _text_of(inputs[0]), cert.get("version"))
    elif kind == "range" and verdict == "accepted":
        _check_alternatives(checks, _text_of(inputs[0]), cert.get("alternatives"))
    elif kind == "satisfies" and verdict == "rejected":
        part = cert.get("rejected_part")
        sub = cert.get("version_certificate") if part == "version" else cert.get("range_certificate")
        sub_input = inputs[0] if part == "version" else inputs[1]
        checks.add("rejected_part_named", part in ("version", "range"))
        if isinstance(sub, dict):
            checks.add("sub_certificate_hash",
                       sub.get("input_sha256") == _sha(sub_input))
            _check_rejection(checks, sub_input, sub)
        else:
            checks.add("sub_certificate_present", False)
    elif kind == "satisfies" and verdict in ("satisfies", "does_not_satisfy"):
        version_text = _text_of(inputs[0])
        _check_version_claim(checks, version_text, cert.get("version"))
        derived = _check_alternatives(
            checks, _text_of(inputs[1]), cert.get("alternatives")
        )
        if derived is not None and isinstance(cert.get("version"), dict):
            version = cert["version"]
            recomputed = any(
                _satisfies_bounds(version, bounds, gate) for bounds, gate in derived
            )
            checks.add(
                "verdict_recomputed_by_interval_arithmetic",
                recomputed == (verdict == "satisfies"),
                f"recomputed satisfies={recomputed}",
            )
    else:
        checks.add("verdict_known_for_kind", False, f"verdict {verdict!r}")
    return {"valid": checks.valid, "checks": checks.items}
