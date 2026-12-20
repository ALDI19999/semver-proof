"""Poles 20 Dec 2026: algebra witnesses at the grammar limits, raw argv
bytes, the oversize gate point, broken pipe, and --json usage errors.

Each case was found by hostile probing against SPEC.md: a witness must be
a version this tool itself accepts (s5), input_sha256 is over the raw
input bytes (s6), oversize is rejected at byte 4096 (s2), no input
produces a traceback (s1/s7), and --json prints exactly one JSON object
(s7)."""

import copy
import hashlib
import json
import os
import subprocess
import sys
import unittest

from proofrange import range_certificate, verify, version_certificate
from proofrange.cert import streamed_certificate
from proofrange.version import parse_version


def algebra_of(range_text):
    cert = range_certificate(range_text.encode())
    assert cert["verdict"] == "accepted", cert
    return cert, cert["alternatives"][0]["algebra"]


class TestAlgebraWitnessAtGrammarLimits(unittest.TestCase):
    def test_witness_never_has_33_prerelease_identifiers(self):
        pre = ".".join(["a"] * 32)  # at the identifier-count limit
        cert, algebra = algebra_of(f">1.0.0-{pre} <1.0.0")
        self.assertEqual(algebra["verdict"], "provably_non_empty")
        witness = parse_version(algebra["witness"]["version"])
        self.assertLessEqual(len(witness.prerelease), 32)
        self.assertTrue(verify("range", [f">1.0.0-{pre} <1.0.0".encode()], cert)["valid"])

    def test_long_identifier_witness_verifies(self):
        # 5 identifiers x 64 chars: canonical witness is >256 chars, well
        # inside the grammar limits, so the verifier must accept it.
        pre = ".".join(["a" * 64] * 5)
        for range_text in (f"=1.0.0-{pre}", f">=1.0.0-{pre} <1.0.0"):
            with self.subTest(range=range_text[:24]):
                cert, algebra = algebra_of(range_text)
                self.assertEqual(algebra["verdict"], "provably_non_empty")
                self.assertGreater(len(algebra["witness"]["version"]), 256)
                parse_version(algebra["witness"]["version"])
                self.assertTrue(
                    verify("range", [range_text.encode()], cert)["valid"])

    def test_prerelease_prefix_witness_found_and_unknown_audited(self):
        # 0.0.0-0 lies below 0.0.0-0.0; the candidate set must find it,
        # and a tampered 'unknown' claim must fail the verifier's audit.
        cert, algebra = algebra_of("<0.0.0-0.0")
        self.assertEqual(algebra["verdict"], "provably_non_empty")
        self.assertEqual(algebra["witness"]["version"], "0.0.0-0")
        self.assertTrue(verify("range", [b"<0.0.0-0.0"], cert)["valid"])
        tampered = copy.deepcopy(cert)
        tampered["alternatives"][0]["algebra"] = {
            "verdict": "unknown",
            "witness": {"reason": "no contradiction pair and no candidate "
                                  "witness; emptiness is not claimed either way"},
        }
        self.assertFalse(verify("range", [b"<0.0.0-0.0"], tampered)["valid"])


class TestRawArgvBytes(unittest.TestCase):
    def test_non_utf8_argv_hash_and_position_are_the_raw_bytes(self):
        raw = b"1.2.\xff"
        proc = subprocess.run(
            [os.fsencode(sys.executable), b"-m", b"proofrange",
             b"version", raw, b"--json"],
            capture_output=True, timeout=20)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stderr, b"")
        cert = json.loads(proc.stdout)
        self.assertEqual(cert["rule_id"], "invalid_utf8")
        self.assertEqual(cert["input_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(cert["position"]["byte_offset"], 4)
        self.assertEqual(cert["position"]["byte_end"], 5)
        # The same raw argv verifies the certificate it produced.
        proc = subprocess.run(
            [os.fsencode(sys.executable), b"-m", b"proofrange",
             b"verify", b"version", raw, b"--json"],
            input=json.dumps(cert).encode(),
            capture_output=True, timeout=20)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class TestOversizeGatePoint(unittest.TestCase):
    def test_multibyte_char_crossing_gate_rejected_at_byte_4096(self):
        data = b"a" * 4095 + "é".encode() + b"b" * 10  # é spans bytes 4095-4096
        for cert in (
            version_certificate(data),
            streamed_certificate("version", data[:4096], len(data),
                                 hashlib.sha256(data).hexdigest()),
        ):
            self.assertEqual(cert["rule_id"], "input_too_large")
            self.assertEqual(cert["position"]["byte_offset"], 4096)
            self.assertEqual(cert["position"]["byte_end"], 4096)
            self.assertTrue(verify("version", [data], cert)["valid"])
        tampered = copy.deepcopy(version_certificate(data))
        tampered["position"]["byte_offset"] = 4095
        tampered["position"]["byte_end"] = 4095
        self.assertFalse(verify("version", [data], tampered)["valid"])


class TestCliHostileEdges(unittest.TestCase):
    def test_broken_pipe_is_exit_1_without_traceback(self):
        read_end, write_end = os.pipe()
        os.close(read_end)  # no reader: the first write gets EPIPE
        proc = subprocess.Popen(
            [sys.executable, "-m", "proofrange", "range", "*", "--json"],
            stdout=write_end, stderr=subprocess.PIPE)
        os.close(write_end)
        _, stderr = proc.communicate(timeout=20)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(stderr, b"")

    def test_json_usage_errors_are_one_json_object(self):
        for args in (["bogus", "--json"], ["version", "--json"],
                     ["version", "1.2.3", "extra", "--json"],
                     ["verify", "bogus", "x", "--json"], ["--json"]):
            with self.subTest(args=args):
                proc = subprocess.run(
                    [sys.executable, "-m", "proofrange", *args],
                    capture_output=True, timeout=20)
                self.assertEqual(proc.returncode, 2)
                payload = json.loads(proc.stdout)  # exactly one object
                self.assertEqual(payload["error"], "usage")


if __name__ == "__main__":
    unittest.main()
