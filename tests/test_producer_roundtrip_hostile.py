"""Producer/verifier round-trip under hostile length (fuzz 19 Dec, night).

The certificate the producer emits must always verify: a rejection span
may not run past the end of the input, and the human message/excerpt
must stay inside the bounds the verifier enforces, however long the
offending token is. CLI stdin must never silently truncate: the hash
and byte count in the certificate describe the whole stream.
"""

import hashlib
import json
import subprocess
import sys
import unittest

from proofrange import range_certificate, satisfies_certificate, verify, version_certificate


def run_cli(*args, stdin=b""):
    return subprocess.run(
        [sys.executable, "-m", "proofrange", *args],
        input=stdin, capture_output=True, timeout=60,
    )


class ProducerCertificateAlwaysVerifiesTest(unittest.TestCase):
    def test_trailing_dot_prerelease_span_stays_inside_input(self):
        for data in (b"1.2.3-0.", b"3-5a.", b"=4.23-0.", b"1.2.3-0. <2"):
            cert = range_certificate(data)
            self.assertEqual(cert["rule_id"], "empty_prerelease_identifier", data)
            self.assertLessEqual(cert["position"]["scalar_end"], len(data), data)
            self.assertTrue(verify("range", [data], cert)["valid"], data)
        cert = satisfies_certificate(b"1.2.3", b"1.2.3-0.")
        self.assertTrue(
            verify("satisfies", [b"1.2.3", b"1.2.3-0."], cert)["valid"])

    def test_long_offending_token_message_and_excerpt_bounded(self):
        cases = [
            (b"0" * 3000 + b".1.2", "leading_zero_core"),
            (b"a" * 4096, "invalid_comparator"),
            (b"1.2.3-" + b"a" * 4000, "identifier_too_long"),
            (b"1." * 2000, "too_many_core_components"),
            ("é".encode() * 2000, "invalid_comparator"),
            ("\U0001f600".encode() * 1000, "invalid_comparator"),
        ]
        for data, rule in cases:
            for kind, make in (("version", version_certificate),
                               ("range", range_certificate)):
                cert = make(data)
                if cert["verdict"] != "rejected":
                    continue
                self.assertLessEqual(len(cert["message"]), 512, (kind, rule))
                self.assertLessEqual(len(cert["expected"]), 512, (kind, rule))
                self.assertLessEqual(len(cert["excerpt"]), 480, (kind, rule))
                self.assertTrue(verify(kind, [data], cert)["valid"],
                                (kind, data[:20], cert["rule_id"]))

    def test_invalid_utf8_byte_span_is_the_raw_bad_bytes(self):
        for data, span in ((b"\xff\xfe", (0, 1)), (b"1.2.3\xff", (5, 6)),
                           (b"1.2.\xc3", (4, 5)), (b"\xe2\x82", (0, 2))):
            cert = version_certificate(data)
            self.assertEqual(cert["rule_id"], "invalid_utf8", data)
            self.assertEqual(
                (cert["position"]["byte_offset"], cert["position"]["byte_end"]),
                span, data)
            self.assertTrue(verify("version", [data], cert)["valid"], data)

    def test_position_byte_fields_must_be_strict_ints(self):
        for field, bad in (("byte_offset", False), ("byte_offset", 0.0),
                           ("byte_end", True), ("byte_end", 1.0)):
            cert = version_certificate(b"01.2.3")
            cert["position"][field] = bad
            self.assertFalse(verify("version", [b"01.2.3"], cert)["valid"],
                             (field, bad))


class CliStdinNeverTruncatesTest(unittest.TestCase):
    def test_oversize_stdin_hash_and_count_describe_whole_stream(self):
        data = b"9" * 100_000
        proc = run_cli("version", "--stdin", "--json", stdin=data)
        self.assertEqual(proc.returncode, 1)
        cert = json.loads(proc.stdout)
        self.assertEqual(cert["rule_id"], "input_too_large")
        self.assertEqual(cert["input_sha256"],
                         hashlib.sha256(data).hexdigest())
        self.assertIn("100000 bytes", cert["message"])
        self.assertTrue(verify("version", [data], cert)["valid"])

    def test_verify_deeply_nested_json_is_invalid_not_internal_error(self):
        proc = run_cli("verify", "version", "1.2.3", "--json",
                       stdin=b"[" * 100_000 + b"]" * 100_000)
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn(b"Traceback", proc.stderr)
        result = json.loads(proc.stdout)
        self.assertFalse(result["valid"])
        self.assertIn("checks", result)

    def test_verify_non_json_constants_rejected(self):
        proc = run_cli("verify", "version", "1.2.3", "--json",
                       stdin=b'{"cert_version": NaN}')
        self.assertEqual(proc.returncode, 1)
        self.assertFalse(json.loads(proc.stdout)["valid"])

    def test_verify_padded_valid_certificate_still_valid(self):
        cert = json.dumps(version_certificate(b"1.2.3")).encode()
        proc = run_cli("verify", "version", "1.2.3",
                       stdin=b" " * (2 << 20) + cert)
        self.assertEqual(proc.returncode, 0, proc.stdout[:200])

    def test_double_dash_lets_flag_like_input_through(self):
        proc = run_cli("version", "--", "--json")
        self.assertEqual(proc.returncode, 1)  # rejected as a version
        self.assertIn(b"REJECTED", proc.stdout)


class NamedDeviationStarAlternativeTest(unittest.TestCase):
    def test_star_alternative_does_not_swallow_prerelease_alternative(self):
        # npm collapses '* || 1.2.3-alpha' to '*', losing the prerelease
        # alternative. SPEC s4 names this deviation: each alternative
        # keeps its own prerelease gate.
        cert = satisfies_certificate(b"1.2.3-alpha", b"* || 1.2.3-alpha")
        self.assertEqual(cert["verdict"], "satisfies")
        self.assertTrue(verify(
            "satisfies", [b"1.2.3-alpha", b"* || 1.2.3-alpha"], cert)["valid"])


if __name__ == "__main__":
    unittest.main()
