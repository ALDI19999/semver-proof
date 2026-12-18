"""Hostile-input tests: bytes, not just strings. Every case must end in a
structured certificate, a documented exit code, and no traceback."""

import json
import subprocess
import sys
import unittest

from proofrange import range_certificate, verify, version_certificate

HOSTILE_BYTES = [
    (b"\xff\xfe1.2.3", "invalid_utf8"),
    (b"1.2.3\xff", "invalid_utf8"),
    (b"\xc3\x28", "invalid_utf8"),  # invalid 2-byte sequence
    (b"\xed\xa0\x80", "invalid_utf8"),  # UTF-8 encoded surrogate
    (b"1.2.3\x00", "control_character"),
    (b"\xef\xbb\xbf1.2.3", "bom_not_allowed"),
    (b"9" * 5000, "input_too_large"),
    (b"1." * 3000, "input_too_large"),
    ("1.2.3\u202e".encode(), "bidi_control_character"),
    ("1.2.3\u2066".encode(), "bidi_control_character"),
    ("1.2.3\u200d".encode(), "zero_width_character"),
    (b"1.2.3\x7f", "control_character"),
    (b"1.2.3\r\n", "control_character"),
]


class TestHostileBytes(unittest.TestCase):
    def test_hostile_bytes_rejected_with_named_rule(self):
        for data, rule in HOSTILE_BYTES:
            with self.subTest(data=data[:24], rule=rule):
                cert = version_certificate(data)
                self.assertEqual(cert["verdict"], "rejected")
                self.assertEqual(cert["rule_id"], rule)
                self.assertTrue(verify("version", [data], cert)["valid"])

    def test_exactly_at_size_limit_is_parsed_not_truncated(self):
        data = b"1.2.3-" + b"a" * 64  # well under the gate
        self.assertEqual(version_certificate(data)["verdict"], "accepted")
        data = b"a" * 4096  # at the limit: grammar decides, gate does not
        cert = version_certificate(data)
        self.assertNotEqual(cert.get("rule_id"), "input_too_large")
        data = b"a" * 4097
        self.assertEqual(version_certificate(data)["rule_id"], "input_too_large")

    def test_range_gate_applies_too(self):
        cert = range_certificate(b"^1.2.3\x00")
        self.assertEqual(cert["rule_id"], "control_character")


def run_cli(*args, stdin=b""):
    return subprocess.run(
        [sys.executable, "-m", "proofrange", *args],
        input=stdin,
        capture_output=True,
        timeout=20,
    )


class TestCliContract(unittest.TestCase):
    def test_exit_codes(self):
        self.assertEqual(run_cli("version", "1.2.3").returncode, 0)
        self.assertEqual(run_cli("version", "01.2.3").returncode, 1)
        self.assertEqual(run_cli("satisfies", "2.0.0", "^1.2.3").returncode, 1)
        self.assertEqual(run_cli("nonsense").returncode, 2)
        self.assertEqual(run_cli().returncode, 2)

    def test_json_mode_is_one_object_no_traceback(self):
        for args in (("version", "01.2.3"), ("range", "||"),
                     ("satisfies", "x", "y")):
            with self.subTest(args=args):
                proc = run_cli(*args, "--json")
                self.assertNotIn(b"Traceback", proc.stderr)
                json.loads(proc.stdout.decode())

    def test_stdin_bytes_gate(self):
        proc = run_cli("version", "--stdin", "--json", stdin=b"\xff\xfe")
        cert = json.loads(proc.stdout.decode())
        self.assertEqual(cert["rule_id"], "invalid_utf8")
        self.assertEqual(proc.returncode, 1)

    def test_verify_round_trip_through_cli(self):
        cert = version_certificate(b"01.2.3")
        proc = run_cli(
            "verify", "version", "01.2.3",
            stdin=json.dumps(cert).encode(),
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn(b"VALID", proc.stdout)

    def test_verify_rejects_garbage_certificate(self):
        proc = run_cli("verify", "version", "1.2.3", stdin=b"not json")
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn(b"Traceback", proc.stderr)


if __name__ == "__main__":
    unittest.main()
