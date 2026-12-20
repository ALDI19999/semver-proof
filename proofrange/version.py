"""Input gate + strict SemVer 2.0.0 version parser.

Every failure is a Rejection carrying a stable rule id and an exact position
(UTF-8 byte offset + Unicode scalar index). Nothing here raises anything else
for input-driven reasons, and nothing allocates in proportion to hostile
input beyond the 4096-byte gate.
"""

from __future__ import annotations

from dataclasses import dataclass

MAX_INPUT_BYTES = 4096
MAX_NUMBER_DIGITS = 15
MAX_IDENTIFIER_CHARS = 64
MAX_IDENTIFIERS = 32

_DIGITS = "0123456789"
_IDENT_CHARS = frozenset(
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-"
)
_BIDI = frozenset(range(0x202A, 0x202F)) | frozenset(range(0x2066, 0x206A))
_ZERO_WIDTH = frozenset((0x200B, 0x200C, 0x200D))


class Rejection(Exception):
    """A structured refusal: rule id, message, expected, exact span."""

    def __init__(self, rule_id, message, expected, scalar_start, scalar_end=None,
                 byte_start=None, byte_end=None):
        # Human text is bounded at this single door: a message may
        # interpolate the offending token, and a hostile token can be
        # thousands of characters. Certificates promise <=512 chars.
        message = message if len(message) <= 512 else message[:509] + "..."
        expected = expected if len(expected) <= 512 else expected[:509] + "..."
        super().__init__(message)
        self.rule_id = rule_id
        self.message = message
        self.expected = expected
        self.scalar_start = scalar_start
        self.scalar_end = scalar_start if scalar_end is None else scalar_end
        # Set only when the byte span cannot be derived from decoded
        # text (invalid UTF-8: the replacement character is 3 bytes,
        # the bad raw bytes may be 1). The span is the raw bad bytes.
        self.byte_start = byte_start
        self.byte_end = byte_end


@dataclass(frozen=True)
class Version:
    major: int
    minor: int
    patch: int
    prerelease: tuple = ()
    build: tuple = ()

    def canonical(self):
        text = f"{self.major}.{self.minor}.{self.patch}"
        if self.prerelease:
            text += "-" + ".".join(self.prerelease)
        if self.build:
            text += "+" + ".".join(self.build)
        return text

    def tuple3(self):
        return (self.major, self.minor, self.patch)

    def to_dict(self):
        return {
            "major": self.major,
            "minor": self.minor,
            "patch": self.patch,
            "prerelease": list(self.prerelease),
            "build": list(self.build),
            "canonical": self.canonical(),
        }


def compare(a: Version, b: Version) -> int:
    """SemVer 2.0.0 section 11 precedence. Build metadata is ignored."""
    for left, right in ((a.major, b.major), (a.minor, b.minor), (a.patch, b.patch)):
        if left != right:
            return -1 if left < right else 1
    if not a.prerelease and not b.prerelease:
        return 0
    if not a.prerelease:
        return 1  # a release outranks any of its prereleases
    if not b.prerelease:
        return -1
    for left, right in zip(a.prerelease, b.prerelease):
        if left == right:
            continue
        left_num = left.isdigit()
        right_num = right.isdigit()
        if left_num and right_num:
            return -1 if int(left) < int(right) else 1
        if left_num:
            return -1  # numeric identifiers rank below alphanumeric
        if right_num:
            return 1
        return -1 if left < right else 1
    if len(a.prerelease) == len(b.prerelease):
        return 0
    return -1 if len(a.prerelease) < len(b.prerelease) else 1


def too_large_rejection(prefix: bytes, total: int) -> Rejection:
    """The input_too_large rejection from a bounded prefix + true total.

    Lets a streaming caller hash/count an unbounded stream while keeping
    only the first MAX_INPUT_BYTES bytes, and still issue a certificate
    whose count (and, via the caller, hash) describes the whole input.
    """
    prefix = prefix[:MAX_INPUT_BYTES]
    try:
        scalar = len(prefix.decode("utf-8"))
    except UnicodeDecodeError as err:
        scalar = len(prefix[: err.start].decode("utf-8", "ignore"))
    return Rejection(
        "input_too_large",
        f"input is {total} bytes; the limit is {MAX_INPUT_BYTES}",
        f"at most {MAX_INPUT_BYTES} bytes",
        scalar,
        # The gate point is byte 4096 exactly, even when a multibyte
        # character crosses it and the scalar count stops before it.
        byte_start=MAX_INPUT_BYTES,
        byte_end=MAX_INPUT_BYTES,
    )


def gate_bytes(data: bytes) -> str:
    """Bytes -> str, or a Rejection. The only door hostile input walks through."""
    if len(data) > MAX_INPUT_BYTES:
        raise too_large_rejection(data, len(data))
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as err:
        scalar = len(data[: err.start].decode("utf-8"))
        raise Rejection(
            "invalid_utf8",
            f"byte {err.start} is not valid UTF-8 ({err.reason})",
            "strict UTF-8",
            scalar,
            scalar + 1,
            byte_start=err.start,
            byte_end=min(err.end, len(data)),
        ) from None
    gate_text(text)
    return text


def gate_text(text: str) -> None:
    for index, char in enumerate(text):
        code = ord(char)
        if code == 0xFEFF:
            rule = "bom_not_allowed" if index == 0 else "zero_width_character"
            raise Rejection(
                rule,
                "byte-order mark / U+FEFF is not allowed",
                "no U+FEFF",
                index,
                index + 1,
            )
        if code in _BIDI:
            raise Rejection(
                "bidi_control_character",
                f"bidirectional control U+{code:04X} is not allowed",
                "no bidi controls",
                index,
                index + 1,
            )
        if code in _ZERO_WIDTH:
            raise Rejection(
                "zero_width_character",
                f"zero-width character U+{code:04X} is not allowed",
                "no zero-width characters",
                index,
                index + 1,
            )
        if (code < 0x20 and char != "\t") or code == 0x7F:
            raise Rejection(
                "control_character",
                f"control character U+{code:04X} is not allowed",
                "printable text (tab is the only separator)",
                index,
                index + 1,
            )


def position_dict(text: str, scalar_start: int, scalar_end: int) -> dict:
    """Both units, always: UTF-8 byte offset and Unicode scalar index."""
    byte_start = len(text[:scalar_start].encode("utf-8"))
    byte_end = byte_start + len(text[scalar_start:scalar_end].encode("utf-8"))
    return {
        "byte_offset": byte_start,
        "byte_end": byte_end,
        "scalar_index": scalar_start,
        "scalar_end": scalar_end,
    }


def excerpt(text: str, scalar_start: int, scalar_end: int) -> str:
    """Bounded, escaped window around the offending span."""
    lo = max(0, scalar_start - 16)
    # Bounded however long the offending span is: at most 16 scalars of
    # context, 16 of span, 16 after (<=288 chars once escaped).
    hi = min(len(text), max(min(scalar_end, scalar_start + 16),
                            scalar_start + 1) + 16)
    window = text[lo:hi]
    return "".join(
        char if 0x20 <= ord(char) < 0x7F
        else f"\\u{ord(char):04x}" if ord(char) <= 0xFFFF
        else f"\\U{ord(char):08x}"
        for char in window
    )


class _Scanner:
    def __init__(self, text, offset=0):
        self.text = text
        self.pos = offset
        self.end = len(text)

    def peek(self):
        return self.text[self.pos] if self.pos < self.end else ""

    def fail(self, rule, message, expected, start=None, end=None):
        start = self.pos if start is None else start
        raise Rejection(rule, message, expected, start, start if end is None else end)


def _read_core_number(scan: _Scanner, name: str) -> int:
    start = scan.pos
    char = scan.peek()
    if char in (" ", "\t"):
        scan.fail(
            "whitespace_not_allowed",
            f"whitespace is not allowed in a version (before {name})",
            "no whitespace",
            start,
            start + 1,
        )
    if char == ".":
        scan.fail(
            "empty_core_component",
            f"{name} component is empty",
            f"a numeric {name}",
            start,
            start + 1,
        )
    if not char:
        scan.fail(
            "missing_core_component",
            f"version ends before the {name} component",
            f"a numeric {name}",
            start,
        )
    if char not in _DIGITS:
        scan.fail(
            "expected_digit",
            f"{name} must start with a digit, found {char!r}",
            f"a numeric {name} (no 'v' prefix, no sign)",
            start,
            start + 1,
        )
    while scan.peek() in _DIGITS and scan.peek():
        scan.pos += 1
    digits = scan.text[start : scan.pos]
    if len(digits) > 1 and digits[0] == "0":
        scan.fail(
            "leading_zero_core",
            f"{name} {digits!r} has a leading zero",
            f"{name} without leading zeros",
            start,
            scan.pos,
        )
    if len(digits) > MAX_NUMBER_DIGITS:
        scan.fail(
            "number_too_large",
            f"{name} has {len(digits)} digits; the limit is {MAX_NUMBER_DIGITS}",
            f"at most {MAX_NUMBER_DIGITS} digits",
            start,
            scan.pos,
        )
    return int(digits)


def _read_identifiers(scan: _Scanner, kind: str) -> tuple:
    """kind is 'prerelease' or 'build'. Scanner sits just past '-' or '+'."""
    identifiers = []
    while True:
        start = scan.pos
        while scan.peek() in _IDENT_CHARS and scan.peek():
            scan.pos += 1
        ident = scan.text[start : scan.pos]
        if not ident:
            char = scan.peek()
            if char in (" ", "\t"):
                scan.fail(
                    "whitespace_not_allowed",
                    f"whitespace is not allowed in a version (in {kind})",
                    "no whitespace",
                    start,
                    start + 1,
                )
            if char and char not in ".+":
                # A non-empty identifier in a foreign alphabet (e.g. a
                # Greek or full-width character) is not "empty": name
                # the actual offending character.
                scan.fail(
                    "invalid_character",
                    f"unexpected character {char!r} in {kind} identifier",
                    f"a {kind} identifier [0-9A-Za-z-]",
                    start,
                    start + 1,
                )
            scan.fail(
                f"empty_{kind}_identifier",
                f"{kind} identifier is empty",
                f"a non-empty {kind} identifier [0-9A-Za-z-]",
                start,
                start + (1 if char else 0),
            )
        if len(ident) > MAX_IDENTIFIER_CHARS:
            scan.fail(
                "identifier_too_long",
                f"{kind} identifier has {len(ident)} characters; "
                f"the limit is {MAX_IDENTIFIER_CHARS}",
                f"at most {MAX_IDENTIFIER_CHARS} characters",
                start,
                scan.pos,
            )
        if kind == "prerelease" and ident.isdigit():
            if len(ident) > 1 and ident[0] == "0":
                scan.fail(
                    "leading_zero_prerelease",
                    f"numeric prerelease identifier {ident!r} has a leading zero",
                    "numeric prerelease identifiers without leading zeros",
                    start,
                    scan.pos,
                )
            if len(ident) > MAX_NUMBER_DIGITS:
                scan.fail(
                    "number_too_large",
                    f"numeric prerelease identifier has {len(ident)} digits; "
                    f"the limit is {MAX_NUMBER_DIGITS}",
                    f"at most {MAX_NUMBER_DIGITS} digits",
                    start,
                    scan.pos,
                )
        identifiers.append(ident)
        if len(identifiers) > MAX_IDENTIFIERS:
            scan.fail(
                "too_many_identifiers",
                f"more than {MAX_IDENTIFIERS} {kind} identifiers",
                f"at most {MAX_IDENTIFIERS} {kind} identifiers",
                start,
                scan.pos,
            )
        char = scan.peek()
        if char == ".":
            scan.pos += 1
            continue
        return tuple(identifiers)


def parse_version(text: str, offset: int = 0, stop_at=None) -> Version:
    """Parse a strict version. With stop_at, parse text[offset:stop_at] but
    report positions in the full text (used for range comparators)."""
    if stop_at is None:
        stop_at = len(text)
    scan = _Scanner(text[:stop_at], offset)
    if scan.pos >= scan.end:
        scan.fail("empty_input", "input is empty", "a version like 1.2.3", offset)
    major = _read_core_number(scan, "major")
    for name in ("minor", "patch"):
        char = scan.peek()
        if char in (" ", "\t"):
            scan.fail(
                "whitespace_not_allowed",
                "whitespace is not allowed in a version",
                "no whitespace",
                scan.pos,
                scan.pos + 1,
            )
        if not char:
            scan.fail(
                "missing_core_component",
                f"version ends before the {name} component",
                f"'.' followed by a numeric {name}",
                scan.pos,
            )
        if char != ".":
            scan.fail(
                "expected_dot",
                f"expected '.' before {name}, found {char!r}",
                f"'.' followed by a numeric {name}",
                scan.pos,
                scan.pos + 1,
            )
        scan.pos += 1
        if not scan.peek():
            scan.fail(
                "empty_core_component",
                f"{name} component is empty",
                f"a numeric {name}",
                scan.pos,
            )
        value = _read_core_number(scan, name)
        if name == "minor":
            minor = value
        else:
            patch = value
    prerelease = ()
    build = ()
    char = scan.peek()
    if char == ".":
        scan.fail(
            "too_many_core_components",
            "a version has exactly three core components",
            "'-', '+' or end of input after patch",
            scan.pos,
            scan.pos + 1,
        )
    if char == "-":
        scan.pos += 1
        prerelease = _read_identifiers(scan, "prerelease")
        char = scan.peek()
    if char == "+":
        scan.pos += 1
        build = _read_identifiers(scan, "build")
        char = scan.peek()
    if char:
        if char in (" ", "\t"):
            scan.fail(
                "whitespace_not_allowed",
                "whitespace is not allowed in a version",
                "no whitespace",
                scan.pos,
                scan.pos + 1,
            )
        scan.fail(
            "invalid_character",
            f"unexpected character {char!r}",
            "end of input",
            scan.pos,
            scan.pos + 1,
        )
    return Version(major, minor, patch, prerelease, build)
