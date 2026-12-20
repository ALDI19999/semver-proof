"""Independent certificate verifier.

This module deliberately imports nothing from the parser modules. It
re-derives every verdict from the certificate's structured claims using its
own ordering, its own desugaring table, its own reader for the comparator
source text at each claimed span, interval arithmetic for satisfaction,
and per-rule witness predicates for rejections. A certificate that lies —
flipped verdict, moved position, altered bound, a comparator quietly
dropped or rewritten, an invented rule — fails here even if it is
well-formed JSON.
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
    "dangling_hyphen", "hyphen_not_alone",
    "too_many_alternatives", "too_many_comparators",
}

_DIGITS = "0123456789"
_IDENT_CHARS = frozenset(
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-"
)
_OPS = ("<=", ">=", "<", ">", "=", "^", "~")


def _is_ascii_digits(text):
    # str.isdigit() also accepts full-width and other Unicode digits;
    # the grammar does not, and neither may the verifier.
    return bool(text) and all(char in _DIGITS for char in text)


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _strict_eq(claimed, expected):
    """Type-strict equality for certificate claims.

    JSON true and 1.0 are not the integer 1, and 1 is not the boolean
    true, however Python's == feels about it. A type-confused claim is
    tampering, so scalars must match in type as well as value.
    """
    if isinstance(expected, bool) or isinstance(claimed, bool):
        return type(claimed) is type(expected) and claimed == expected
    if isinstance(expected, dict):
        return (
            isinstance(claimed, dict)
            and set(claimed) == set(expected)
            and all(_strict_eq(claimed[key], expected[key]) for key in expected)
        )
    if isinstance(expected, (list, tuple)):
        return (
            isinstance(claimed, list)
            and len(claimed) == len(expected)
            and all(_strict_eq(a, b) for a, b in zip(claimed, expected))
        )
    if isinstance(expected, int):
        return _is_int(claimed) and claimed == expected
    return type(claimed) is type(expected) and claimed == expected


def _ident_ok(ident, prerelease):
    if not isinstance(ident, str) or not ident or len(ident) > 64:
        return False
    if any(char not in _IDENT_CHARS for char in ident):
        return False
    if prerelease and _is_ascii_digits(ident):
        if len(ident) > 1 and ident[0] == "0":
            return False
        if len(ident) > 15:
            return False
    return True


def _ident_list_ok(idents, prerelease):
    return (
        isinstance(idents, list)
        and len(idents) <= 32
        and all(_ident_ok(ident, prerelease) for ident in idents)
    )


def _short(value, depth=0):
    """Bounded repr for certificate-derived values in check details.

    A hostile certificate may carry integers with thousands of digits;
    formatting one with repr()/f-string raises ValueError past Python's
    int->str limit, which would break verify()'s never-raises contract.
    """
    if isinstance(value, bool) or value is None:
        return repr(value)
    if isinstance(value, int):
        if abs(value) < 10 ** 18:
            return str(value)
        return f"<int, ~{value.bit_length() * 3 // 10 + 1} digits>"
    if isinstance(value, str):
        return repr(value if len(value) <= 80 else value[:77] + "...")
    if depth >= 3:
        return "<...>"
    if isinstance(value, (list, tuple)):
        items = ", ".join(_short(item, depth + 1) for item in value[:8])
        return f"[{items}{', ...' if len(value) > 8 else ''}]"
    if isinstance(value, dict):
        items = ", ".join(
            f"{_short(key, depth + 1)}: {_short(item, depth + 1)}"
            for key, item in list(value.items())[:8]
        )
        return "{" + items + ("..." if len(value) > 8 else "") + "}"
    return f"<{type(value).__name__}>"


class _Checks:
    def __init__(self):
        self.items = []

    def add(self, name, ok, detail=""):
        if not isinstance(detail, str):
            detail = _short(detail)
        self.items.append(
            {"check": name, "ok": bool(ok), "detail": detail[:300]}
        )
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
        left_num = _is_ascii_digits(left)
        right_num = _is_ascii_digits(right)
        if left_num and right_num:
            return -1 if int(left) < int(right) else 1
        if left_num:
            return -1
        if right_num:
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
        # npm: '<*' and '>*' are the empty range '<0.0.0-0', not '*'.
        if op in ("<", ">"):
            return [("<", _version_dict(0, 0, 0, ("0",)))]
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
    bounds = [(">=", _version_dict(partial[0] or 0, partial[1] or 0, partial[2] or 0, prerelease))]
    if upper_partial[0] is None:
        pass  # wildcard upper endpoint: no upper bound
    elif upper_partial[1] is not None and upper_partial[2] is not None:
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


def _read_partial(body):
    """Verifier's own partial reader: '1.2.x', '1', '1.2.3-alpha'.

    Returns (partial, prerelease) with partial padded to three slots of
    int|None, or None if the text is not a partial in the locked dialect.
    """
    if not body or "+" in body:
        return None
    core, dash, pre_text = body.partition("-")
    prerelease = []
    if dash:
        prerelease = pre_text.split(".")
        if not _ident_list_ok(prerelease, prerelease=True) or not prerelease:
            return None
    parts = core.split(".")
    if not 1 <= len(parts) <= 3:
        return None
    partial = []
    seen_wildcard = False
    for part in parts:
        if part in ("x", "X", "*"):
            seen_wildcard = True
            partial.append(None)
            continue
        if seen_wildcard or not _is_ascii_digits(part):
            return None
        if len(part) > 15 or (len(part) > 1 and part[0] == "0"):
            return None
        partial.append(int(part))
    while len(partial) < 3:
        partial.append(None)
    if prerelease and any(component is None for component in partial):
        return None
    return partial, prerelease


def _read_comparator_source(source):
    """Re-derive a comparator's structured claims from its source text.

    This is what binds the certificate to the input: the claimed op,
    partial, prerelease and hyphen upper end must be exactly what the
    written comparator says, not merely internally consistent.
    """
    if not isinstance(source, str) or not source:
        return None
    if source != source.strip(" \t"):
        return None
    tokens = [token for token in source.replace("\t", " ").split(" ") if token]
    if len(tokens) == 3 and tokens[1] == "-":
        low = _read_partial(tokens[0])
        high = _read_partial(tokens[2])
        if low is None or high is None:
            return None
        gate = []
        if low[1]:
            gate.append(list(low[0]))
        if high[1] and list(high[0]) not in gate:
            gate.append(list(high[0]))
        return {
            "kind": "hyphen",
            "op": "-",
            "partial": low[0],
            "prerelease": low[1],
            "hyphen_upper": high[0],
            "hyphen_upper_prerelease": high[1],
            "gate_tuples": gate,
        }
    if len(tokens) == 2 and tokens[0] in _OPS:
        op, body = tokens
    elif len(tokens) == 1:
        op, body = "", tokens[0]
        for candidate in _OPS:
            if body.startswith(candidate):
                op, body = candidate, body[len(candidate):]
                break
    else:
        return None
    if not body:
        return None
    read = _read_partial(body)
    if read is None:
        return None
    partial, prerelease = read
    if op in ("^", "~") and partial[0] is None:
        return None
    if partial[0] is None:
        kind = "any"
    elif op == "^":
        kind = "caret"
    elif op == "~":
        kind = "tilde"
    elif partial[1] is not None and partial[2] is not None:
        kind = "exact" if op in ("", "=") else "inequality"
    else:
        kind = "x_range"
    return {
        "kind": kind,
        "op": op,
        "partial": partial,
        "prerelease": prerelease,
        "gate_tuples": [list(partial)] if prerelease else [],
    }


def _bound_shape_ok(bound):
    if not isinstance(bound, dict) or bound.get("op") not in ("<", "<=", ">", ">=", "="):
        return False
    version = bound.get("version")
    if not isinstance(version, dict):
        return False
    if not all(_is_int(version.get(key)) and 0 <= version[key] < 10**16
               for key in ("major", "minor", "patch")):
        return False
    if version.get("build") != []:
        return False
    if not _ident_list_ok(version.get("prerelease"), prerelease=True):
        return False
    return version.get("canonical") == _canonical(
        version["major"], version["minor"], version["patch"],
        version["prerelease"], (),
    )


def _check_alternatives(checks, text, alternatives):
    """Returns list of (bounds, gate_tuples) re-derived, or None on failure.

    Bounds are the verifier's own desugaring of the comparator source
    text, and the claimed comparator spans must cover the whole range:
    separators inside an alternative, '||' between alternatives, nothing
    else. Dropping, adding, reordering or rewriting a comparator breaks
    either the source binding or the coverage.
    """
    derived = []
    if not isinstance(alternatives, list) or not alternatives:
        checks.add("alternatives_present", False, "no alternatives in certificate")
        return None
    checks.add("alternatives_within_limit", len(alternatives) <= 16,
               f"{len(alternatives)} alternatives")
    total_comparators = 0
    prev_end = None
    prev_alternative = None
    for alt_index, alternative in enumerate(alternatives):
        if not isinstance(alternative, dict):
            checks.add(f"alternative_{alt_index}_is_object", False)
            return None
        comparators = alternative.get("comparators")
        if not isinstance(comparators, list) or not comparators:
            checks.add(f"alternative_{alt_index}_comparators_present", False)
            return None
        total_comparators += len(comparators)
        bounds = []
        gate = []
        for comparator in comparators:
            if not isinstance(comparator, dict):
                checks.add(f"alternative_{alt_index}_comparator_is_object", False)
                return None
            span = comparator.get("span") or {}
            start, end = span.get("scalar_index"), span.get("scalar_end")
            source_ok = (
                _is_int(start)
                and _is_int(end)
                and 0 <= start <= end <= len(text)
                and text[start:end] == comparator.get("source")
            )
            checks.add(
                f"alternative_{alt_index}_comparator_source_at_span",
                source_ok,
                f"source {_short(comparator.get('source'))} at span {_short(start)}:{_short(end)}",
            )
            if not source_ok:
                return None
            # Coverage: the gap since the previous comparator may contain
            # only separators, plus exactly one '||' at an alternative
            # boundary.
            if prev_end is None:
                gap_ok = text[:start].strip(" \t") == ""
                gap_detail = f"before first comparator: {_short(text[:start])}"
            elif alt_index == prev_alternative:
                gap = text[prev_end:start]
                gap_ok = bool(gap) and gap.strip(" \t") == ""
                gap_detail = f"between comparators: {_short(gap)}"
            else:
                gap = text[prev_end:start]
                gap_ok = gap.strip(" \t") == "||"
                gap_detail = f"between alternatives: {_short(gap)}"
            checks.add(
                f"alternative_{alt_index}_comparator_coverage",
                gap_ok and start >= (prev_end or 0),
                gap_detail,
            )
            if not gap_ok:
                return None
            prev_end, prev_alternative = end, alt_index

            expected_claims = _read_comparator_source(comparator.get("source"))
            claims_ok = expected_claims is not None and all(
                _strict_eq(comparator.get(field), expected_claims[field])
                for field in expected_claims
            )
            if expected_claims is not None and expected_claims["kind"] != "hyphen":
                claims_ok = claims_ok and "hyphen_upper" not in comparator
            checks.add(
                f"alternative_{alt_index}_comparator_claims_match_source",
                claims_ok,
                f"source {_short(comparator.get('source'))} re-read as "
                f"{_short(expected_claims)} vs claimed "
                f"op={_short(comparator.get('op'))} "
                f"partial={_short(comparator.get('partial'))} "
                f"prerelease={_short(comparator.get('prerelease'))}",
            )
            if not claims_ok:
                return None
            try:
                expected = _expected_bounds(expected_claims)
            except Exception as err:  # malformed structured claims
                checks.add(f"alternative_{alt_index}_desugar", False, str(err))
                return None
            claimed_bounds = comparator.get("bounds")
            shape_ok = (
                isinstance(claimed_bounds, list)
                and all(_bound_shape_ok(bound) for bound in claimed_bounds)
            )
            claimed = [_bound_key(bound) for bound in claimed_bounds] if shape_ok else None
            wanted = [
                (op, v["major"], v["minor"], v["patch"], tuple(v["prerelease"]))
                for op, v in expected
            ]
            checks.add(
                f"alternative_{alt_index}_bounds_match_desugaring",
                shape_ok and claimed == wanted,
                f"claimed {_short(claimed)} vs re-derived {_short(wanted)}",
            )
            bounds.extend(
                {"op": op, "version": version} for op, version in expected
            )
            for gate_tuple in expected_claims["gate_tuples"]:
                if gate_tuple not in gate:
                    gate.append(gate_tuple)
        claimed_gate = alternative.get("gate_tuples")
        checks.add(
            f"alternative_{alt_index}_gate_tuples",
            _strict_eq(claimed_gate, gate),
            f"claimed {_short(claimed_gate)} vs re-derived {_short(gate)}",
        )
        _check_algebra(checks, alt_index, alternative, bounds, gate)
        derived.append((bounds, gate))
    trailing_ok = prev_end is not None and text[prev_end:].strip(" \t") == ""
    checks.add("range_coverage_complete", trailing_ok,
               f"after last comparator: {_short(text[prev_end:])}" if prev_end is not None else "")
    checks.add("comparators_within_limit", total_comparators <= 64,
               f"{total_comparators} comparators")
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
    """Verifier's own strict version reader for algebra witnesses."""
    # Longest canonical witness inside the grammar limits: three
    # 15-digit core numbers, 32 identifiers of 64 chars, dots and dash.
    if not isinstance(text, str) or not text or len(text) > 2127:
        return None
    core, dash, pre = text.partition("-")
    parts = core.split(".")
    if len(parts) != 3:
        return None
    numbers = []
    for part in parts:
        if not _is_ascii_digits(part) or len(part) > 15:
            return None
        if len(part) > 1 and part[0] == "0":
            return None
        numbers.append(int(part))
    prerelease = pre.split(".") if dash else []
    if dash and not _ident_list_ok(prerelease, prerelease=True):
        return None
    version = _version_dict(numbers[0], numbers[1], numbers[2], prerelease)
    if version["canonical"] != text:
        return None
    return version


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


def _minimum_empty_bound(bounds):
    """A strict bound below 0.0.0-0, the lowest version that exists."""
    for bound in bounds:
        version = bound["version"]
        if (
            bound["op"] == "<"
            and (version["major"], version["minor"], version["patch"]) == (0, 0, 0)
            and list(version.get("prerelease") or []) == ["0"]
        ):
            return bound
    return None


def _candidate_witness(bounds, gate):
    """Verifier's own bounded witness search, to audit 'unknown' claims."""
    seeds = [bound["version"] for bound in bounds]
    seeds += [_version_dict(0, 0, 0), _version_dict(1, 0, 0)]
    seen = set()
    for seed in seeds:
        variants = [
            seed,
            _version_dict(seed["major"], seed["minor"], seed["patch"]),
            _version_dict(seed["major"], seed["minor"], seed["patch"] + 1),
            _version_dict(seed["major"], seed["minor"] + 1, 0),
            _version_dict(seed["major"] + 1, 0, 0),
        ]
        if seed.get("prerelease"):
            # Mirror the producer's candidate set exactly, including the
            # grammar limits a witness must itself satisfy: no appending
            # past 32 identifiers, prefixes below, last-identifier bump.
            prerelease = list(seed["prerelease"])
            if len(prerelease) < 32:
                variants.append(
                    _version_dict(
                        seed["major"], seed["minor"], seed["patch"],
                        prerelease + ["1"],
                    )
                )
            for cut in range(len(prerelease) - 1, 0, -1):
                variants.append(
                    _version_dict(seed["major"], seed["minor"], seed["patch"],
                                  prerelease[:cut])
                )
            last = prerelease[-1]
            bumped = None
            if isinstance(last, str) and _is_ascii_digits(last):
                if int(last) < 10**15 - 1:
                    bumped = str(int(last) + 1)
            elif isinstance(last, str) and len(last) < 64:
                bumped = last + "0"
            if bumped is not None:
                variants.append(
                    _version_dict(seed["major"], seed["minor"], seed["patch"],
                                  prerelease[:-1] + [bumped])
                )
        for variant in variants:
            if max(variant["major"], variant["minor"], variant["patch"]) > 10**15 - 1:
                continue
            if variant["canonical"] in seen:
                continue
            seen.add(variant["canonical"])
            if _satisfies_bounds(variant, bounds, gate):
                return variant
    return None


def _successor_pair(bounds):
    """Strongest bounds forming >X and <successor(X): provably empty."""
    lowers = [b for b in bounds if b["op"] in (">", ">=", "=")]
    uppers = [b for b in bounds if b["op"] in ("<", "<=", "=")]
    if not lowers or not uppers:
        return None
    # strongest = greatest lower / least upper by precedence, strict wins ties
    lower = lowers[0]
    for bound in lowers:
        result = _compare(bound["version"], lower["version"])
        if result > 0 or (result == 0 and bound["op"] == ">" and lower["op"] != ">"):
            lower = bound
    upper = uppers[0]
    for bound in uppers:
        result = _compare(bound["version"], upper["version"])
        if result < 0 or (result == 0 and bound["op"] == "<" and upper["op"] != "<"):
            upper = bound
    if lower["op"] != ">" or upper["op"] != "<":
        return None
    version = lower["version"]
    if version.get("prerelease"):
        successor = _version_dict(
            version["major"], version["minor"], version["patch"],
            list(version["prerelease"]) + ["0"],
        )
    else:
        successor = _version_dict(
            version["major"], version["minor"], version["patch"] + 1, ("0",)
        )
    if _compare(upper["version"], successor) != 0:
        return None
    return lower, upper


def _check_algebra(checks, index, alternative, bounds, gate):
    algebra = alternative.get("algebra")
    if not isinstance(algebra, dict):
        checks.add(f"alternative_{index}_algebra_present", False)
        return
    verdict = algebra.get("verdict")
    witness = algebra.get("witness")
    if not isinstance(witness, dict):
        witness = {}
    contradiction = _contradiction(bounds)
    minimum_empty = _minimum_empty_bound(bounds)
    successor_pair = _successor_pair(bounds)
    if verdict == "provably_empty":
        pair_ok = contradiction is not None and witness.get("lower_bound") == _bound_text(
            contradiction[0]
        ) and witness.get("upper_bound") == _bound_text(contradiction[1])
        minimum_ok = (
            minimum_empty is not None
            and witness.get("upper_bound") == _bound_text(minimum_empty)
            and "lower_bound" not in witness
        )
        successor_ok = successor_pair is not None and witness.get(
            "lower_bound"
        ) == _bound_text(successor_pair[0]) and witness.get(
            "upper_bound"
        ) == _bound_text(successor_pair[1])
        checks.add(f"alternative_{index}_algebra_empty_witness",
                   pair_ok or minimum_ok or successor_ok, f"witness {_short(witness)}")
    elif verdict == "provably_non_empty":
        version = _parse_witness_version(witness.get("version"))
        ok = version is not None and _satisfies_bounds(version, bounds, gate)
        checks.add(f"alternative_{index}_algebra_witness_satisfies", ok,
                   f"witness {_short(witness.get('version'))}")
        checks.add(f"alternative_{index}_algebra_no_contradiction",
                   contradiction is None and minimum_empty is None)
    elif verdict == "unknown":
        found = _candidate_witness(bounds, gate)
        checks.add(
            f"alternative_{index}_algebra_unknown_honest",
            contradiction is None and minimum_empty is None
            and successor_pair is None and found is None,
            "unknown claimed but emptiness/non-emptiness is provable"
            if (contradiction or minimum_empty or successor_pair or found) else "",
        )
    else:
        checks.add(f"alternative_{index}_algebra_verdict_known", False,
                   f"verdict {_short(verdict)}")


def _check_version_claim(checks, text, claim):
    if not isinstance(claim, dict):
        checks.add("version_claim_present", False)
        return
    types_ok = (
        all(_is_int(claim.get(key)) and 0 <= claim[key] < 10**15
            for key in ("major", "minor", "patch"))
        and _ident_list_ok(claim.get("prerelease"), prerelease=True)
        and _ident_list_ok(claim.get("build"), prerelease=False)
    )
    checks.add("version_claim_types", types_ok,
               f"major={_short(claim.get('major'))} "
               f"minor={_short(claim.get('minor'))} "
               f"patch={_short(claim.get('patch'))}")
    if not types_ok:
        return
    rebuilt = _canonical(
        claim["major"], claim["minor"], claim["patch"],
        claim["prerelease"], claim["build"],
    )
    checks.add("version_reconstruction_equals_input", rebuilt == text,
               f"{_short(rebuilt)} vs input {_short(text)}")
    checks.add("version_canonical_field", claim.get("canonical") == rebuilt)


def _excerpt(text, start, end):
    lo = max(0, start - 16)
    hi = min(len(text), max(min(end, start + 16), start + 1) + 16)
    return "".join(
        char if 0x20 <= ord(char) < 0x7F
        else f"\\u{ord(char):04x}" if ord(char) <= 0xFFFF
        else f"\\U{ord(char):08x}"
        for char in text[lo:hi]
    )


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
            return len(data[:err.start].decode("utf-8")) == start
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
        return _is_ascii_digits(span) and len(span) > 1 and span[0] == "0"
    if rule == "number_too_large":
        return _is_ascii_digits(span) and len(span) > 15
    if rule == "identifier_too_long":
        return span is not None and len(span) > 64
    if rule in ("empty_core_component", "empty_prerelease_identifier",
                "empty_build_identifier"):
        return (start >= len(text) or char in ".+- \t"
                or (start > 0 and text[start - 1] in ".+-"))
    if rule == "missing_core_component":
        return start >= len(text)
    if rule == "expected_digit":
        return bool(char) and char not in _DIGITS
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
        # ASCII digits only: a full-width digit component is exactly the
        # invalid comparator this rule exists for.
        return bool(span) and not all(char in _DIGITS + "." for char in span)
    if rule == "wildcard_before_number":
        return _is_ascii_digits(span) and any(c in text[:start] for c in "xX*")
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
    if rule == "hyphen_not_alone":
        if not span:
            return False
        tokens = [t for t in span.replace("\t", " ").split(" ") if t]
        return len(tokens) > 3 and "-" in tokens
    return False


def _check_rejection(checks, data, cert):
    text = _text_of(data)
    rule = cert.get("rule_id")
    checks.add("rule_id_known", rule in _KNOWN_RULES, f"rule {_short(rule)}")
    position = cert.get("position")
    if not isinstance(position, dict):
        position = {}
    start, end = position.get("scalar_index"), position.get("scalar_end")
    shape_ok = (
        _is_int(start) and _is_int(end)
        and 0 <= start <= end <= len(text)
    )
    checks.add("position_shape", shape_ok, f"span {_short(start)}:{_short(end)} of {len(text)}")
    if not shape_ok:
        return
    if rule == "input_too_large":
        # The gate point is byte 4096 exactly, even when a multibyte
        # character crosses it and the scalar count stops before it.
        byte_start = byte_end = 4096
    elif rule == "invalid_utf8":
        # The byte span is the raw bad bytes, re-derived from the decode
        # error itself; the replacement character's 3 bytes are not it.
        try:
            data.decode("utf-8")
            byte_start = byte_end = -1
        except UnicodeDecodeError as err:
            byte_start, byte_end = err.start, min(err.end, len(data))
    else:
        byte_start = len(text[:start].encode("utf-8"))
        byte_end = byte_start + len(text[start:end].encode("utf-8"))
    checks.add(
        "position_byte_scalar_consistent",
        _is_int(position.get("byte_offset"))
        and position.get("byte_offset") == byte_start
        and _is_int(position.get("byte_end"))
        and position.get("byte_end") == byte_end,
        f"claimed {_short(position.get('byte_offset'))}:"
        f"{_short(position.get('byte_end'))} "
        f"vs recomputed {byte_start}:{byte_end}",
    )
    # The excerpt is derived from the input at the claimed span; a
    # certificate may not quote text that is not there. Gate rejections
    # quote from the bounded prefix the gate actually examined.
    try:
        basis = data.decode("utf-8") if len(data) <= 4096 else None
    except UnicodeDecodeError:
        basis = None
    if basis is None:
        basis = data[:4096].decode("utf-8", "replace")
    checks.add(
        "excerpt_matches_input_at_span",
        cert.get("excerpt") == _excerpt(basis, start, end),
        f"claimed excerpt {_short(cert.get('excerpt'))}",
    )
    checks.add(
        "message_and_expected_present",
        isinstance(cert.get("message"), str) and 0 < len(cert["message"]) <= 512
        and isinstance(cert.get("expected"), str)
        and 0 < len(cert["expected"]) <= 512,
    )
    if rule in _KNOWN_RULES:
        checks.add(
            "rule_witness_at_position",
            _rule_witness(rule, data, text, start, end),
            f"rule {_short(rule)} at {_short(start)}:{_short(end)} span {_short(text[start:end])}",
        )


def _expected_trace(version, derived):
    traces = []
    for index, (bounds, gate) in enumerate(derived):
        bound_trace = []
        bounds_ok = True
        for bound in bounds:
            result = _compare(version, bound["version"])
            holds = {
                "<": result < 0, "<=": result <= 0, ">": result > 0,
                ">=": result >= 0, "=": result == 0,
            }[bound["op"]]
            bounds_ok = bounds_ok and holds
            bound_trace.append({"bound": _bound_text(bound), "holds": holds})
        gate_ok = True
        gate_reason = "version has no prerelease tag"
        if version.get("prerelease"):
            wanted = [version["major"], version["minor"], version["patch"]]
            gate_ok = wanted in gate
            gate_reason = (
                f"a written comparator carries prerelease on {wanted}"
                if gate_ok
                else f"no written comparator carries prerelease on {wanted}"
            )
        satisfied = bounds_ok and gate_ok
        traces.append({
            "bounds": bound_trace,
            "bounds_ok": bounds_ok,
            "gate_ok": gate_ok,
            "gate_reason": gate_reason,
            "alternative": index,
            "satisfied": satisfied,
        })
        if satisfied:
            break
    return traces


_SCHEMAS = {
    ("version", "accepted"): {
        "cert_version", "kind", "input_sha256", "verdict", "version",
        "rules_fired",
    },
    ("version", "rejected"): {
        "cert_version", "kind", "input_sha256", "verdict", "rule_id",
        "message", "expected", "position", "excerpt",
    },
    ("range", "accepted"): {
        "cert_version", "kind", "input_sha256", "verdict", "alternatives",
    },
    ("range", "rejected"): {
        "cert_version", "kind", "input_sha256", "verdict", "rule_id",
        "message", "expected", "position", "excerpt",
    },
    ("satisfies", "satisfies"): {
        "cert_version", "kind", "input_sha256", "verdict", "version",
        "alternatives", "trace",
    },
    ("satisfies", "does_not_satisfy"): {
        "cert_version", "kind", "input_sha256", "verdict", "version",
        "alternatives", "trace",
    },
    ("satisfies", "rejected"): {
        "cert_version", "kind", "input_sha256", "verdict", "rejected_part",
        "version_certificate",
    },
    ("satisfies", "rejected_range"): {
        "cert_version", "kind", "input_sha256", "verdict", "rejected_part",
        "range_certificate",
    },
}


def _schema_ok(kind, cert):
    """Exact v1 top-level key set: extra or missing fields are tampering."""
    verdict = cert.get("verdict")
    if kind == "satisfies" and verdict == "rejected":
        key = ("satisfies", "rejected_range"
               if cert.get("rejected_part") == "range" else "rejected")
    else:
        key = (kind, verdict)
    expected = _SCHEMAS.get(key)
    return expected is not None and set(cert) == expected


_VERSION_KEYS = {"major", "minor", "patch", "prerelease", "build", "canonical"}
_COMPARATOR_KEYS = {
    "kind", "op", "partial", "prerelease", "gate_tuples", "source",
    "span", "bounds",
}
_WITNESS_KEY_SETS = (
    {"version"},
    {"reason"},
    {"upper_bound", "reason"},
    {"lower_bound", "upper_bound", "reason"},
)


def _keys_exact(obj, expected):
    # A non-object is some other check's failure; an object with the
    # wrong key set is schema tampering.
    return not isinstance(obj, dict) or set(obj) == expected


def _nested_schema_ok(cert):
    """Exact v1 key sets at every level below the top.

    An extra field smuggled inside a version claim, alternative,
    comparator, span, bound, algebra witness, trace entry, position,
    or sub-certificate is tampering, exactly as at the top level.
    """
    if not _keys_exact(cert.get("version"), _VERSION_KEYS):
        return False
    if not _keys_exact(
        cert.get("position"),
        {"byte_offset", "byte_end", "scalar_index", "scalar_end"},
    ):
        return False
    alternatives = cert.get("alternatives")
    if isinstance(alternatives, list):
        for alternative in alternatives:
            if not _keys_exact(
                alternative, {"comparators", "gate_tuples", "algebra"}
            ):
                return False
            if not isinstance(alternative, dict):
                continue
            algebra = alternative.get("algebra")
            if not _keys_exact(algebra, {"verdict", "witness"}):
                return False
            if isinstance(algebra, dict):
                witness = algebra.get("witness")
                if isinstance(witness, dict) and set(witness) not in _WITNESS_KEY_SETS:
                    return False
            comparators = alternative.get("comparators")
            if not isinstance(comparators, list):
                continue
            for comparator in comparators:
                if isinstance(comparator, dict):
                    expected = _COMPARATOR_KEYS
                    if comparator.get("kind") == "hyphen":
                        expected = expected | {
                            "hyphen_upper", "hyphen_upper_prerelease",
                        }
                    if set(comparator) != expected:
                        return False
                    if not _keys_exact(
                        comparator.get("span"),
                        {"scalar_index", "scalar_end"},
                    ):
                        return False
                    bounds = comparator.get("bounds")
                    if isinstance(bounds, list):
                        for bound in bounds:
                            if not _keys_exact(bound, {"op", "version"}):
                                return False
                            if isinstance(bound, dict) and not _keys_exact(
                                bound.get("version"), _VERSION_KEYS
                            ):
                                return False
    trace = cert.get("trace")
    if isinstance(trace, list):
        for entry in trace:
            if not _keys_exact(
                entry,
                {"alternative", "bounds", "bounds_ok", "gate_ok",
                 "gate_reason", "satisfied"},
            ):
                return False
            if isinstance(entry, dict) and isinstance(entry.get("bounds"), list):
                for bound in entry["bounds"]:
                    if not _keys_exact(bound, {"bound", "holds"}):
                        return False
    for sub_key in ("version_certificate", "range_certificate"):
        sub = cert.get(sub_key)
        if isinstance(sub, dict) and not _nested_schema_ok(sub):
            return False
    return True


def verify(kind, inputs, cert):
    """kind: version|range|satisfies. inputs: list of raw bytes (1 or 2).
    Returns {valid, checks:[...]}. Never raises on a malformed
    certificate: malformed is simply invalid."""
    try:
        return _verify(kind, inputs, cert)
    except Exception as err:  # hostile certificate: invalid, not a crash
        return {
            "valid": False,
            "checks": [{
                "check": "certificate_well_formed",
                "ok": False,
                "detail": f"malformed certificate ({type(err).__name__})",
            }],
        }


def _verify(kind, inputs, cert):
    checks = _Checks()
    if not isinstance(cert, dict):
        checks.add("certificate_is_object", False)
        return {"valid": False, "checks": checks.items}
    checks.add("cert_version", _is_int(cert.get("cert_version"))
               and cert.get("cert_version") == 1)
    checks.add("kind_matches", cert.get("kind") == kind,
               f"claimed {_short(cert.get('kind'))}")
    if kind == "satisfies":
        combined = inputs[0] + b"\n" + inputs[1]
        checks.add("input_hash", cert.get("input_sha256") == _sha(combined))
    else:
        checks.add("input_hash", cert.get("input_sha256") == _sha(inputs[0]))
    verdict = cert.get("verdict")
    checks.add("schema_exact_keys", _schema_ok(kind, cert),
               f"keys {_short(sorted(cert))}")
    checks.add("nested_schema_exact_keys", _nested_schema_ok(cert))

    if verdict == "rejected" and kind in ("version", "range"):
        _check_rejection(checks, inputs[0], cert)
    elif kind == "version" and verdict == "accepted":
        _check_version_claim(checks, _text_of(inputs[0]), cert.get("version"))
        checks.add(
            "rules_fired_exact",
            _strict_eq(cert.get("rules_fired"), [
                "core_three_numeric_components",
                "no_leading_zeros_in_core",
                "prerelease_identifiers_valid",
                "build_identifiers_valid",
                "build_ignored_for_precedence",
            ]),
        )
    elif kind == "range" and verdict == "accepted":
        _check_alternatives(checks, _text_of(inputs[0]), cert.get("alternatives"))
    elif kind == "satisfies" and verdict == "rejected":
        part = cert.get("rejected_part")
        sub = cert.get("version_certificate") if part == "version" else cert.get("range_certificate")
        sub_input = inputs[0] if part == "version" else inputs[1]
        checks.add("rejected_part_named", part in ("version", "range"))
        if isinstance(sub, dict):
            checks.add("sub_certificate_kind",
                       sub.get("kind") == part and _is_int(sub.get("cert_version"))
                       and sub.get("cert_version") == 1
                       and sub.get("verdict") == "rejected")
            checks.add("sub_certificate_hash",
                       sub.get("input_sha256") == _sha(sub_input))
            checks.add("sub_certificate_schema_exact_keys",
                       _schema_ok(part, sub))
            _check_rejection(checks, sub_input, sub)
        else:
            checks.add("sub_certificate_present", False)
    elif kind == "satisfies" and verdict in ("satisfies", "does_not_satisfy"):
        version_text = _text_of(inputs[0])
        _check_version_claim(checks, version_text, cert.get("version"))
        derived = _check_alternatives(
            checks, _text_of(inputs[1]), cert.get("alternatives")
        )
        if derived is not None and isinstance(cert.get("version"), dict) \
                and _is_int(cert["version"].get("major")):
            version = cert["version"]
            recomputed = any(
                _satisfies_bounds(version, bounds, gate) for bounds, gate in derived
            )
            checks.add(
                "verdict_recomputed_by_interval_arithmetic",
                recomputed == (verdict == "satisfies"),
                f"recomputed satisfies={recomputed}",
            )
            checks.add(
                "trace_recomputed",
                _strict_eq(cert.get("trace"), _expected_trace(version, derived)),
                "trace must match the re-derived per-bound evaluation",
            )
    else:
        checks.add("verdict_known_for_kind", False, f"verdict {_short(verdict)}")
    return {"valid": checks.valid, "checks": checks.items}
