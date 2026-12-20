"""Checkpoint hour 36: output encoding is part of the contract.

SPEC.md s1/s7: every input ends in a structured result with the named
rule and exact position, and exit codes mean what they say. That must
hold even when the judge's terminal cannot encode the output (an ASCII
stdout, e.g. PYTHONIOENCODING=ascii or a C locale without coercion):
the human-readable rendering contains non-ASCII (the offending
character itself, an em dash in usage/verify details), and letting the
locale encoding decide turned a named rejection into internal_error,
a VALID certificate into exit 1, and --help into exit 1.
"""

import json
import os
import subprocess
import sys
import unittest


def run_ascii(args, stdin=b""):
    env = dict(os.environ, PYTHONIOENCODING="ascii")
    return subprocess.run(
        [sys.executable, "-m", "proofrange"] + args,
        input=stdin, capture_output=True, env=env)


class TestAsciiStdout(unittest.TestCase):
    def test_rejection_keeps_named_rule_and_position(self):
        proc = run_ascii(["version", "１.2.3"])  # full-width digit
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertNotIn(b"internal_error", proc.stdout)
        self.assertIn(b"REJECTED [expected_digit]", proc.stdout)
        self.assertIn(b"at byte 0, scalar 0", proc.stdout)
        # The offending character survives, UTF-8 encoded.
        self.assertIn("１".encode("utf-8"), proc.stdout)
        self.assertEqual(proc.stderr, b"")

    def test_help_is_exit_0(self):
        proc = run_ascii(["--help"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(b"Usage:", proc.stdout)
        self.assertNotIn(b"internal_error", proc.stdout)

    def test_valid_certificate_verifies_exit_0(self):
        cert = run_ascii(["version", "１.2.3", "--json"])
        self.assertEqual(cert.returncode, 1)
        json.loads(cert.stdout)  # --json stays one JSON object
        proc = run_ascii(["verify", "version", "１.2.3"], stdin=cert.stdout)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(b"VALID certificate", proc.stdout)
        self.assertNotIn(b"internal_error", proc.stdout)

    def test_closed_stdin_is_empty_input_not_internal_error(self):
        # fd 0 closed at exec: sys.stdin is None. That is an empty
        # stream, not a crash: --stdin rejects empty_input, verify
        # reports an invalid (absent) certificate.
        for args, marker in (
                (["version", "--stdin", "--json"], b"empty_input"),
                (["verify", "version", "1.2.3"], b"INVALID certificate")):
            with self.subTest(args=args):
                proc = subprocess.run(
                    [sys.executable, "-m", "proofrange"] + args,
                    capture_output=True,
                    preexec_fn=lambda: os.close(0))
                self.assertEqual(proc.returncode, 1,
                                 proc.stdout + proc.stderr)
                self.assertIn(marker, proc.stdout)
                self.assertNotIn(b"internal_error", proc.stdout)

    def test_usage_error_is_exit_2_on_stderr(self):
        proc = run_ascii(["bogus"])
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn(b"Usage:", proc.stderr)
        self.assertNotIn(b"internal_error", proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
