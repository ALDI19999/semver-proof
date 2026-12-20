"""Command line interface.

Exit codes: 0 accepted / satisfies / certificate valid;
1 rejected / does not satisfy / certificate invalid; 2 usage error.
--json prints exactly one JSON object on stdout. No input, however hostile,
produces a traceback: the top level converts even unexpected errors into a
structured rejection (and the test suite asserts that path is never needed
for the named edge cases).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys

from .cert import (
    range_certificate,
    satisfies_certificate,
    streamed_certificate,
    to_json,
    version_certificate,
)
from .verifier import verify
from .version import MAX_INPUT_BYTES

# A legitimate certificate is far smaller; the cap only stops a hostile
# stream from allocating without bound. Exceeding it is reported as
# such, never silently truncated into a parse error.
MAX_CERTIFICATE_BYTES = 16 << 20

USAGE = """ProofRange — proof-carrying SemVer (Precision lane)

Usage:
  python3 -m proofrange version <input> [--json]
  python3 -m proofrange range <input> [--json]
  python3 -m proofrange satisfies <version> <range> [--json]
  python3 -m proofrange verify <kind> <input> [<input2>] < certificate.json
  python3 -m proofrange <version|range> --stdin [--json]

kind for verify is version, range or satisfies (satisfies takes two inputs).
Exit codes: 0 accepted/satisfies/valid, 1 rejected/does-not-satisfy/invalid,
2 usage error. See SPEC.md for the locked dialect and certificate schema.
"""


def _bytes_of(argument: str) -> bytes:
    # os.fsencode reverses the surrogateescape decoding Python applied
    # to argv, so undecodable bytes reach the gate exactly as typed:
    # the certificate hash and byte positions describe the raw input,
    # not a CESU re-encoding of it.
    try:
        return os.fsencode(argument)
    except UnicodeEncodeError:
        return argument.encode("utf-8", "surrogatepass")


def _print(text="", file=None):
    """Write one line as UTF-8 bytes, whatever the locale encoding is.

    The human rendering contains non-ASCII on purpose (the offending
    character, an em dash in usage/verify details). Letting an ASCII
    stdout decide turned a named rejection into internal_error, a
    VALID certificate into exit 1, and --help into exit 1. Writing
    bytes keeps the structured result and the exit code intact;
    BrokenPipeError still propagates to the handler in main().
    """
    stream = sys.stdout if file is None else file
    buffer = getattr(stream, "buffer", None)
    if buffer is not None:
        buffer.write(text.encode("utf-8", "backslashreplace") + b"\n")
        buffer.flush()
        return
    try:
        print(text, file=stream, flush=True)
    except UnicodeEncodeError:
        encoding = getattr(stream, "encoding", None) or "utf-8"
        print(text.encode(encoding, "backslashreplace").decode(encoding),
              file=stream, flush=True)


def _usage(as_json, code, to_stdout=False):
    """Usage text, or in --json mode exactly one JSON object (SPEC s7)."""
    if as_json:
        payload = {"usage": USAGE}
        if code:
            payload["error"] = "usage"
        _print(json.dumps(payload, sort_keys=True))
    elif code and not to_stdout:
        _print(USAGE, file=sys.stderr)
    else:
        _print(USAGE)
    return code


def _silence_broken_pipe():
    """Point stdout at /dev/null so interpreter shutdown does not turn
    a handled BrokenPipeError into exit 120 with a stderr traceback."""
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
    except (OSError, ValueError):
        pass


def _human(cert: dict) -> str:
    verdict = cert["verdict"]
    kind = cert["kind"]
    if verdict == "rejected":
        sub = cert.get("version_certificate") or cert.get("range_certificate") or cert
        position = sub["position"]
        return (
            f"REJECTED [{sub['rule_id']}] {sub['message']}\n"
            f"  at byte {position['byte_offset']}, scalar {position['scalar_index']}"
            f"  excerpt: {sub['excerpt']!r}\n"
            f"  expected: {sub['expected']}"
        )
    if kind == "version":
        version = cert["version"]
        return (
            f"ACCEPTED version {version['canonical']}\n"
            f"  core {version['major']}.{version['minor']}.{version['patch']}"
            f"  prerelease {version['prerelease'] or '-'}"
            f"  build {version['build'] or '-'} (ignored for precedence)"
        )
    if kind == "range":
        lines = ["ACCEPTED range"]
        for index, alternative in enumerate(cert["alternatives"]):
            bounds = [
                bound["op"] + bound["version"]["canonical"]
                for comp in alternative["comparators"]
                for bound in comp["bounds"]
            ]
            algebra = alternative["algebra"]
            lines.append(
                f"  alternative {index}: {' '.join(bounds)}"
                f"  gate {alternative['gate_tuples'] or '-'}"
                f"  algebra {algebra['verdict']} {algebra['witness']}"
            )
        return "\n".join(lines)
    if kind == "satisfies":
        lines = [
            f"{'SATISFIES' if verdict == 'satisfies' else 'DOES NOT SATISFY'}"
            f"  {cert['version']['canonical']}"
        ]
        for trace in cert["trace"]:
            lines.append(
                f"  alternative {trace['alternative']}: "
                f"bounds_ok={trace['bounds_ok']} gate_ok={trace['gate_ok']}"
                f" ({trace['gate_reason']})"
            )
        return "\n".join(lines)
    return verdict


def _emit(cert, as_json):
    _print(to_json(cert) if as_json else _human(cert))
    return 0 if cert["verdict"] in ("accepted", "satisfies") else 1


def _stdin_buffer():
    """Binary stdin, or an empty stream when fd 0 was closed at exec
    (sys.stdin is None then). A closed stdin is empty input with a
    named rejection, never an internal_error."""
    if sys.stdin is None:
        return io.BytesIO(b"")
    buffer = getattr(sys.stdin, "buffer", None)
    if buffer is not None:
        return buffer
    return io.BytesIO(sys.stdin.read().encode("utf-8", "surrogateescape"))


def _read_streamed_input():
    """Hash/count the whole stdin stream, keep only a bounded prefix."""
    digest = hashlib.sha256()
    prefix = bytearray()
    total = 0
    stream = _stdin_buffer()
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        digest.update(chunk)
        total += len(chunk)
        if len(prefix) < MAX_INPUT_BYTES:
            prefix += chunk[: MAX_INPUT_BYTES - len(prefix)]
    return bytes(prefix), total, digest.hexdigest()


def _read_certificate_bytes():
    """Read stdin up to the certificate cap; None if it exceeds it."""
    raw = bytearray()
    stream = _stdin_buffer()
    while True:
        chunk = stream.read(65536)
        if not chunk:
            return bytes(raw)
        raw += chunk
        if len(raw) > MAX_CERTIFICATE_BYTES:
            return None


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--" in argv:  # everything after -- is literal input, even --json
        cut = argv.index("--")
        head, tail = argv[:cut], argv[cut + 1:]
    else:
        head, tail = argv, []
    as_json = "--json" in head
    argv = [arg for arg in head if arg != "--json"] + tail
    command = argv[0] if argv else ""
    try:
        if not argv or argv[0] in ("-h", "--help", "help"):
            return _usage(as_json, 0 if argv else 2, to_stdout=True)
        args = argv[1:]
        if command in ("version", "range"):
            if args == ["--stdin"]:
                prefix, total, digest = _read_streamed_input()
                cert = streamed_certificate(command, prefix, total, digest)
            elif len(args) == 1:
                data = _bytes_of(args[0])
                cert = (
                    version_certificate(data)
                    if command == "version"
                    else range_certificate(data)
                )
            else:
                return _usage(as_json, 2)
            return _emit(cert, as_json)
        if command == "satisfies":
            if len(args) != 2:
                return _usage(as_json, 2)
            cert = satisfies_certificate(_bytes_of(args[0]), _bytes_of(args[1]))
            return _emit(cert, as_json)
        if command == "verify":
            if not args or args[0] not in ("version", "range", "satisfies"):
                return _usage(as_json, 2)
            kind = args[0]
            inputs = [_bytes_of(arg) for arg in args[1:]]
            if len(inputs) != (2 if kind == "satisfies" else 1):
                return _usage(as_json, 2)
            raw = _read_certificate_bytes()
            if raw is None:
                result = {
                    "valid": False,
                    "checks": [{
                        "check": "certificate_size",
                        "ok": False,
                        "detail": f"certificate exceeds {MAX_CERTIFICATE_BYTES} bytes",
                    }],
                }
                _print(json.dumps(result, sort_keys=True) if as_json
                       else "INVALID certificate: too large")
                return 1

            def no_duplicate_keys(pairs):
                obj = {}
                for key, value in pairs:
                    if key in obj:
                        raise ValueError(f"duplicate key {key!r}")
                    obj[key] = value
                return obj

            def no_non_json_constants(name):
                raise ValueError(f"non-JSON constant {name}")

            try:
                cert = json.loads(
                    raw.decode("utf-8"),
                    object_pairs_hook=no_duplicate_keys,
                    parse_constant=no_non_json_constants,
                )
            except (ValueError, UnicodeDecodeError, RecursionError):
                result = {
                    "valid": False,
                    "checks": [
                        {
                            "check": "certificate_is_json",
                            "ok": False,
                            "detail": "stdin is not a JSON certificate",
                        }
                    ],
                }
                _print(json.dumps(result, sort_keys=True) if as_json else "INVALID certificate: not JSON")
                return 1
            result = verify(kind, inputs, cert)
            if as_json:
                _print(json.dumps(result, sort_keys=True))
            else:
                _print("VALID certificate" if result["valid"] else "INVALID certificate")
                for check in result["checks"]:
                    mark = "ok " if check["ok"] else "FAIL"
                    detail = f" — {check['detail']}" if check["detail"] else ""
                    _print(f"  [{mark}] {check['check']}{detail}")
            return 0 if result["valid"] else 1
        return _usage(as_json, 2)
    except BrokenPipeError:
        _silence_broken_pipe()
        return 1
    except Exception as err:  # last-resort guard: never leak a traceback
        cert = {
            "cert_version": 1,
            "kind": command,
            "verdict": "rejected",
            "rule_id": "internal_error",
            "message": f"unexpected internal error: {type(err).__name__}",
            "expected": "a structured result",
            "position": {
                "byte_offset": 0,
                "byte_end": 0,
                "scalar_index": 0,
                "scalar_end": 0,
            },
            "excerpt": "",
        }
        try:
            _print(to_json(cert) if as_json else _human(cert))
        except BrokenPipeError:
            _silence_broken_pipe()
        return 1


if __name__ == "__main__":
    sys.exit(main())
