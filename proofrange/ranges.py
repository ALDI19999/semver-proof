"""The one locked range dialect (see SPEC.md section 4).

Parsing produces, per alternative, the written comparators plus their
desugaring into primitive bounds. Satisfaction is decided from the primitive
bounds and the prerelease gate; the algebra verdict is three-valued and
witnessed (contradiction pair, concrete witness version, or honest unknown).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .version import (
    MAX_IDENTIFIERS,
    MAX_IDENTIFIER_CHARS,
    MAX_NUMBER_DIGITS,
    Rejection,
    Version,
    compare,
)

MAX_ALTERNATIVES = 16
MAX_COMPARATORS = 64
_WILDCARDS = ("x", "X", "*")
_OPS = ("<=", ">=", "<", ">", "=", "^", "~")


@dataclass(frozen=True)
class Bound:
    op: str  # one of < <= > >= =
    version: Version

    def holds(self, version: Version) -> bool:
        result = compare(version, self.version)
        return {
            "<": result < 0,
            "<=": result <= 0,
            ">": result > 0,
            ">=": result >= 0,
            "=": result == 0,
        }[self.op]

    def text(self):
        return f"{self.op}{self.version.canonical()}"

    def to_dict(self):
        return {"op": self.op, "version": self.version.to_dict()}


@dataclass
class Comparator:
    source: str
    scalar_start: int
    scalar_end: int
    kind: str  # any | exact | inequality | caret | tilde | x_range | hyphen
    op: str  # written operator, "" for bare
    partial: list  # [major, minor, patch], each int | None (wildcard/absent)
    prerelease: tuple = ()
    bounds: list = field(default_factory=list)
    gate_tuples: list = field(default_factory=list)  # [major, minor, patch] lists
    hyphen_upper: list = None  # partial list for hyphen ranges
    hyphen_upper_prerelease: tuple = ()

    def to_dict(self):
        data = {
            "source": self.source,
            "span": {"scalar_index": self.scalar_start, "scalar_end": self.scalar_end},
            "kind": self.kind,
            "op": self.op,
            "partial": self.partial,
            "prerelease": list(self.prerelease),
            "bounds": [bound.to_dict() for bound in self.bounds],
            "gate_tuples": self.gate_tuples,
        }
        if self.kind == "hyphen":
            data["hyphen_upper"] = self.hyphen_upper
            data["hyphen_upper_prerelease"] = list(self.hyphen_upper_prerelease)
        return data


@dataclass
class Alternative:
    comparators: list

    @property
    def bounds(self):
        return [bound for comp in self.comparators for bound in comp.bounds]

    @property
    def gate_tuples(self):
        tuples = []
        for comp in self.comparators:
            for item in comp.gate_tuples:
                if item not in tuples:
                    tuples.append(item)
        return tuples

    def evaluate(self, version: Version):
        """(satisfied, trace) — bounds first, then the prerelease gate."""
        trace = []
        bounds_ok = True
        for bound in self.bounds:
            holds = bound.holds(version)
            bounds_ok = bounds_ok and holds
            trace.append({"bound": bound.text(), "holds": holds})
        gate_ok = True
        gate_reason = "version has no prerelease tag"
        if version.prerelease:
            wanted = list(version.tuple3())
            gate_ok = wanted in self.gate_tuples
            gate_reason = (
                f"a written comparator carries prerelease on {wanted}"
                if gate_ok
                else f"no written comparator carries prerelease on {wanted}"
            )
        return bounds_ok and gate_ok, {
            "bounds": trace,
            "bounds_ok": bounds_ok,
            "gate_ok": gate_ok,
            "gate_reason": gate_reason,
        }

    def algebra(self):
        """Three-valued emptiness verdict with a witness either way."""
        lowers = [b for b in self.bounds if b.op in (">", ">=", "=")]
        uppers = [b for b in self.bounds if b.op in ("<", "<=", "=")]

        def strongest(bounds, want_max):
            best = None
            for bound in bounds:
                if best is None:
                    best = bound
                    continue
                result = compare(bound.version, best.version)
                if result == 0:
                    # exclusive beats inclusive at the same version
                    if bound.op in (">", "<") and best.op in (">=", "<=", "="):
                        best = bound
                elif (result > 0) == want_max:
                    best = bound
            return best

        lower = strongest(lowers, True)
        upper = strongest(uppers, False)
        if lower is not None and upper is not None:
            result = compare(lower.version, upper.version)
            if result > 0 or (
                result == 0 and (lower.op == ">" or upper.op == "<")
            ):
                return {
                    "verdict": "provably_empty",
                    "witness": {
                        "lower_bound": lower.text(),
                        "upper_bound": upper.text(),
                        "reason": "strongest lower bound excludes everything "
                        "the strongest upper bound allows",
                    },
                }
        for bound in self.bounds:
            if bound.op == "<" and bound.version == Version(0, 0, 0, ("0",)):
                # 0.0.0-0 is the lowest version that exists (numeric
                # prerelease identifiers rank below alphanumeric ones),
                # so nothing can lie strictly below it.
                return {
                    "verdict": "provably_empty",
                    "witness": {
                        "upper_bound": bound.text(),
                        "reason": "0.0.0-0 is the minimum version; "
                        "nothing satisfies a strict bound below it",
                    },
                }
        if (
            lower is not None
            and upper is not None
            and lower.op == ">"
            and upper.op == "<"
            and upper.version == _successor(lower.version)
        ):
            return {
                "verdict": "provably_empty",
                "witness": {
                    "lower_bound": lower.text(),
                    "upper_bound": upper.text(),
                    "reason": "the upper bound is the immediate successor "
                    "of the lower bound; no version lies strictly between",
                },
            }
        for candidate in self._candidates(lower, upper):
            satisfied, _ = self.evaluate(candidate)
            if satisfied:
                return {
                    "verdict": "provably_non_empty",
                    "witness": {"version": candidate.canonical()},
                }
        return {
            "verdict": "unknown",
            "witness": {
                "reason": "no contradiction pair and no candidate witness; "
                "emptiness is not claimed either way"
            },
        }

    def _candidates(self, lower, upper):
        seeds = [bound.version for bound in self.bounds]
        seeds += [Version(0, 0, 0), Version(1, 0, 0)]
        seen = set()
        for seed in seeds:
            variants = [
                seed,
                Version(seed.major, seed.minor, seed.patch),
                Version(seed.major, seed.minor, seed.patch + 1),
                Version(seed.major, seed.minor + 1, 0),
                Version(seed.major + 1, 0, 0),
            ]
            if seed.prerelease:
                # A witness must be a version this tool itself accepts:
                # appending past 32 identifiers would break that, so at
                # the limit only same-length moves are offered.
                if len(seed.prerelease) < MAX_IDENTIFIERS:
                    variants.append(
                        Version(
                            seed.major,
                            seed.minor,
                            seed.patch,
                            seed.prerelease + ("1",),
                        )
                    )
                # Prefixes lie below the seed (0.0.0-0 < 0.0.0-0.0), and
                # bumping the last identifier lies just above it without
                # growing the identifier count.
                for cut in range(len(seed.prerelease) - 1, 0, -1):
                    variants.append(
                        Version(seed.major, seed.minor, seed.patch,
                                seed.prerelease[:cut])
                    )
                last = seed.prerelease[-1]
                bumped = None
                if last.isascii() and last.isdigit():
                    if int(last) < 10**15 - 1:
                        bumped = str(int(last) + 1)
                elif len(last) < MAX_IDENTIFIER_CHARS:
                    bumped = last + "0"
                if bumped is not None:
                    variants.append(
                        Version(seed.major, seed.minor, seed.patch,
                                seed.prerelease[:-1] + (bumped,))
                    )
            for variant in variants:
                if max(variant.major, variant.minor, variant.patch) > 10**15 - 1:
                    continue  # witness must be a version this tool accepts
                key = variant.canonical()
                if key not in seen:
                    seen.add(key)
                    yield variant


@dataclass
class Range:
    alternatives: list

    def evaluate(self, version: Version):
        traces = []
        for index, alternative in enumerate(self.alternatives):
            satisfied, trace = alternative.evaluate(version)
            trace["alternative"] = index
            trace["satisfied"] = satisfied
            traces.append(trace)
            if satisfied:
                return True, traces
        return False, traces


def _fail(rule, message, expected, start, end=None):
    raise Rejection(rule, message, expected, start, start if end is None else end)


def _parse_partial(text, start, end):
    """partial := comp ['.' comp ['.' comp ['-' prerelease]]]; returns
    (partial list of int|None, prerelease tuple). Positions are in text."""
    body = text[start:end]
    if "+" in body:
        at = start + body.index("+")
        _fail(
            "build_in_range",
            "build metadata is not allowed in a range comparator",
            "a comparator without '+build'",
            at,
            at + 1,
        )
    prerelease = ()
    core = body
    if "-" in body:
        cut = body.index("-")
        core, pre_text = body[:cut], body[cut + 1 :]
        pre_start = start + cut + 1
        prerelease = _parse_prerelease(text, pre_text, pre_start)
    parts = core.split(".")
    if len(parts) > 3:
        at = start + len(".".join(parts[:3])) + 1
        _fail(
            "too_many_core_components",
            "a comparator partial has at most three components",
            "major[.minor[.patch]]",
            at,
            end,
        )
    partial = []
    seen_wildcard = False
    cursor = start
    names = ("major", "minor", "patch")
    for index, part in enumerate(parts):
        part_start = cursor
        cursor += len(part) + 1
        if part == "":
            _fail(
                "empty_core_component",
                f"{names[index]} component is empty",
                f"a numeric {names[index]} or a wildcard",
                part_start,
                min(part_start + 1, end),
            )
        if part in _WILDCARDS:
            seen_wildcard = True
            partial.append(None)
            continue
        if not part.isdigit() or not part.isascii():
            _fail(
                "invalid_comparator",
                f"{names[index]} component {part!r} is not a number or wildcard",
                "digits, or x/X/* as a whole component",
                part_start,
                part_start + len(part),
            )
        if seen_wildcard:
            _fail(
                "wildcard_before_number",
                f"numeric {names[index]} follows a wildcard",
                "wildcards only in trailing components",
                part_start,
                part_start + len(part),
            )
        if len(part) > 1 and part[0] == "0":
            _fail(
                "leading_zero_core",
                f"{names[index]} {part!r} has a leading zero",
                f"{names[index]} without leading zeros",
                part_start,
                part_start + len(part),
            )
        if len(part) > MAX_NUMBER_DIGITS:
            _fail(
                "number_too_large",
                f"{names[index]} has {len(part)} digits; "
                f"the limit is {MAX_NUMBER_DIGITS}",
                f"at most {MAX_NUMBER_DIGITS} digits",
                part_start,
                part_start + len(part),
            )
        partial.append(int(part))
    while len(partial) < 3:
        partial.append(None)
    if prerelease and any(component is None for component in partial):
        _fail(
            "prerelease_needs_full_version",
            "a prerelease tag needs a full numeric major.minor.patch",
            "a full version before '-'",
            start,
            end,
        )
    return partial, prerelease


def _parse_prerelease(text, pre_text, pre_start):
    if pre_text == "":
        _fail(
            "empty_prerelease_identifier",
            "prerelease identifier is empty",
            "a non-empty prerelease identifier [0-9A-Za-z-]",
            pre_start,
        )
    identifiers = pre_text.split(".")
    cursor = pre_start
    for ident in identifiers:
        ident_start = cursor
        cursor += len(ident) + 1
        if ident == "":
            _fail(
                "empty_prerelease_identifier",
                "prerelease identifier is empty",
                "a non-empty prerelease identifier [0-9A-Za-z-]",
                ident_start,
                # At end of input there is no following character to
                # point at: the span is empty, never past the input.
                min(ident_start + 1, len(text)),
            )
        bad = [char for char in ident if not (char.isascii() and (char.isalnum() or char == "-"))]
        if bad:
            at = ident_start + ident.index(bad[0])
            _fail(
                "invalid_character",
                f"unexpected character {bad[0]!r} in prerelease",
                "[0-9A-Za-z-]",
                at,
                at + 1,
            )
        if len(ident) > MAX_IDENTIFIER_CHARS:
            _fail(
                "identifier_too_long",
                f"prerelease identifier has {len(ident)} characters; "
                f"the limit is {MAX_IDENTIFIER_CHARS}",
                f"at most {MAX_IDENTIFIER_CHARS} characters",
                ident_start,
                ident_start + len(ident),
            )
        if ident.isdigit():
            if len(ident) > 1 and ident[0] == "0":
                _fail(
                    "leading_zero_prerelease",
                    f"numeric prerelease identifier {ident!r} has a leading zero",
                    "numeric prerelease identifiers without leading zeros",
                    ident_start,
                    ident_start + len(ident),
                )
            if len(ident) > MAX_NUMBER_DIGITS:
                _fail(
                    "number_too_large",
                    f"numeric prerelease identifier has {len(ident)} digits; "
                    f"the limit is {MAX_NUMBER_DIGITS}",
                    f"at most {MAX_NUMBER_DIGITS} digits",
                    ident_start,
                    ident_start + len(ident),
                )
    if len(identifiers) > MAX_IDENTIFIERS:
        _fail(
            "too_many_identifiers",
            f"more than {MAX_IDENTIFIERS} prerelease identifiers",
            f"at most {MAX_IDENTIFIERS} prerelease identifiers",
            pre_start,
            pre_start + len(pre_text),
        )
    return tuple(identifiers)


def _filled(partial, prerelease=()):
    return Version(
        partial[0] or 0, partial[1] or 0, partial[2] or 0, tuple(prerelease)
    )


def _next(partial):
    """First version after an x-range: 1.2.x -> 1.3.0-0, 1.x -> 2.0.0-0."""
    major, minor, _ = partial
    if minor is None:
        return Version(major + 1, 0, 0, ("0",))
    return Version(major, minor + 1, 0, ("0",))


def _successor(version):
    """Immediate next version: 1.0.0 -> 1.0.1-0, 1.0.0-alpha -> 1.0.0-alpha.0.

    A prerelease list extended by the smallest identifier (numeric 0)
    is the least version above it; a release's successor is the lowest
    prerelease of the next patch.
    """
    if version.prerelease:
        return Version(
            version.major, version.minor, version.patch,
            version.prerelease + ("0",),
        )
    return Version(version.major, version.minor, version.patch + 1, ("0",))


def desugar(op, partial, prerelease):
    """(kind, bounds) for one written comparator. Pure; verifier re-derives."""
    major, minor, patch = partial
    if major is None:
        # npm: '<*' and '>*' are the empty range '<0.0.0-0', not '*'.
        if op in ("<", ">"):
            return "any", [Bound("<", Version(0, 0, 0, ("0",)))]
        return "any", [Bound(">=", Version(0, 0, 0))]
    full = minor is not None and patch is not None
    base = _filled(partial, prerelease)
    if op == "^":
        if major > 0 or minor is None:
            upper = Version(major + 1, 0, 0, ("0",))
        elif minor > 0 or patch is None:
            upper = Version(0, minor + 1, 0, ("0",))
        else:
            upper = Version(0, 0, patch + 1, ("0",))
        return "caret", [Bound(">=", base), Bound("<", upper)]
    if op == "~":
        if minor is None:
            upper = Version(major + 1, 0, 0, ("0",))
        else:
            upper = Version(major, minor + 1, 0, ("0",))
        return "tilde", [Bound(">=", base), Bound("<", upper)]
    if full:
        if op in ("", "="):
            return "exact", [Bound("=", base)]
        return "inequality", [Bound(op, base)]
    # x-range partial with an optional inequality (npm desugaring table)
    low = _filled(partial)
    high = _next(partial)
    table = {
        "": [Bound(">=", low), Bound("<", high)],
        "=": [Bound(">=", low), Bound("<", high)],
        ">=": [Bound(">=", low)],
        ">": [Bound(">=", Version(high.major, high.minor, high.patch))],
        "<": [Bound("<", Version(low.major, low.minor, low.patch, ("0",)))],
        "<=": [Bound("<", high)],
    }
    return "x_range", table[op]


def _make_comparator(text, start, end, op, partial_start):
    partial, prerelease = _parse_partial(text, partial_start, end)
    if op in ("^", "~") and partial[0] is None:
        _fail(
            "wildcard_major_not_allowed",
            f"'{op}' requires a numeric major version",
            f"'{op}' followed by a numeric major",
            start,
            end,
        )
    kind, bounds = desugar(op, partial, prerelease)
    gate = []
    if prerelease:
        gate.append([partial[0], partial[1], partial[2]])
    return Comparator(
        source=text[start:end],
        scalar_start=start,
        scalar_end=end,
        kind=kind,
        op=op,
        partial=partial,
        prerelease=prerelease,
        bounds=bounds,
        gate_tuples=gate,
    )


def _make_hyphen(text, low_start, low_end, high_start, high_end):
    low_partial, low_pre = _parse_partial(text, low_start, low_end)
    high_partial, high_pre = _parse_partial(text, high_start, high_end)
    # npm allows wildcard endpoints: '* - 2.0.0' is '<=2.0.0' (with the
    # universal >=0.0.0 floor written out), '1.0.0 - *' is '>=1.0.0'.
    bounds = [Bound(">=", _filled(low_partial, low_pre))]
    if high_partial[0] is None:
        pass  # no upper bound
    elif high_partial[1] is not None and high_partial[2] is not None:
        bounds.append(Bound("<=", _filled(high_partial, high_pre)))
    else:
        bounds.append(Bound("<", _next(high_partial)))
    gate = []
    if low_pre:
        gate.append([low_partial[0], low_partial[1], low_partial[2]])
    if high_pre:
        upper_tuple = [high_partial[0], high_partial[1], high_partial[2]]
        if upper_tuple not in gate:
            gate.append(upper_tuple)
    return Comparator(
        source=text[low_start:high_end],
        scalar_start=low_start,
        scalar_end=high_end,
        kind="hyphen",
        op="-",
        partial=low_partial,
        prerelease=low_pre,
        bounds=bounds,
        gate_tuples=gate,
        hyphen_upper=high_partial,
        hyphen_upper_prerelease=high_pre,
    )


def _tokens(text, start, end):
    """Whitespace-separated tokens with spans, within text[start:end]."""
    tokens = []
    index = start
    while index < end:
        if text[index] in (" ", "\t"):
            index += 1
            continue
        token_end = index
        while token_end < end and text[token_end] not in (" ", "\t"):
            token_end += 1
        tokens.append((index, token_end))
        index = token_end
    return tokens


def _parse_alternative(text, start, end):
    tokens = _tokens(text, start, end)
    if not tokens:
        _fail(
            "empty_alternative",
            "an alternative of the range is empty",
            "at least one comparator on each side of '||'",
            start,
        )
    comparators = []
    index = 0
    while index < len(tokens):
        tok_start, tok_end = tokens[index]
        token = text[tok_start:tok_end]
        if token == "-":
            _fail(
                "dangling_hyphen",
                "hyphen range is missing an endpoint",
                "partial - partial, with spaces around '-'",
                tok_start,
                tok_end,
            )
        # hyphen range: partial - partial
        if (
            index + 2 < len(tokens)
            and text[tokens[index + 1][0] : tokens[index + 1][1]] == "-"
        ):
            if comparators or index + 3 != len(tokens):
                _fail(
                    "hyphen_not_alone",
                    "a hyphen range must be the whole alternative",
                    "partial - partial on its own, or comparators without '-'",
                    tokens[0][0],
                    tokens[-1][1],
                )
            high_start, high_end = tokens[index + 2]
            comparators.append(
                _make_hyphen(text, tok_start, tok_end, high_start, high_end)
            )
            index += 3
            continue
        if index + 1 < len(tokens) and text[tokens[index + 1][0] : tokens[index + 1][1]] == "-":
            _fail(
                "dangling_hyphen",
                "hyphen range is missing its upper endpoint",
                "partial - partial, with spaces around '-'",
                tokens[index + 1][0],
                tokens[index + 1][1],
            )
        # operator separated by whitespace: ">= 1.2.3"
        if token in _OPS:
            if index + 1 >= len(tokens):
                _fail(
                    "dangling_operator",
                    f"operator {token!r} has no version after it",
                    f"'{token}' followed by a version partial",
                    tok_start,
                    tok_end,
                )
            next_start, next_end = tokens[index + 1]
            comparators.append(
                _make_comparator(text, tok_start, next_end, token, next_start)
            )
            index += 2
            continue
        op = ""
        partial_start = tok_start
        for candidate in _OPS:
            if token.startswith(candidate):
                op = candidate
                partial_start = tok_start + len(candidate)
                break
        if partial_start >= tok_end:
            _fail(
                "dangling_operator",
                f"operator {token!r} has no version after it",
                "an operator followed by a version partial",
                tok_start,
                tok_end,
            )
        comparators.append(
            _make_comparator(text, tok_start, tok_end, op, partial_start)
        )
        index += 1
    return Alternative(comparators)


def parse_range(text: str) -> Range:
    if text.strip(" \t") == "":
        _fail(
            "empty_alternative",
            "the range is empty",
            "at least one comparator (write '*' for any version)",
            0,
        )
    # split on ||, rejecting a single |
    spans = []
    index = 0
    alt_start = 0
    while index < len(text):
        char = text[index]
        if char == "|":
            if index + 1 < len(text) and text[index + 1] == "|":
                spans.append((alt_start, index))
                index += 2
                alt_start = index
                continue
            _fail(
                "single_pipe",
                "a single '|' does not separate alternatives",
                "'||' between alternatives",
                index,
                index + 1,
            )
        if char == ",":
            _fail(
                "invalid_character",
                "commas do not separate comparators",
                "spaces for AND, '||' for OR",
                index,
                index + 1,
            )
        index += 1
    spans.append((alt_start, len(text)))
    if len(spans) > MAX_ALTERNATIVES:
        _fail(
            "too_many_alternatives",
            f"more than {MAX_ALTERNATIVES} alternatives",
            f"at most {MAX_ALTERNATIVES} alternatives",
            spans[MAX_ALTERNATIVES][0],
        )
    alternatives = []
    total = 0
    for start, end in spans:
        alternative = _parse_alternative(text, start, end)
        total += len(alternative.comparators)
        if total > MAX_COMPARATORS:
            _fail(
                "too_many_comparators",
                f"more than {MAX_COMPARATORS} comparators",
                f"at most {MAX_COMPARATORS} comparators",
                start,
            )
        alternatives.append(alternative)
    return Range(alternatives)
