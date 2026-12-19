"""Hostile-certificate tests: verify() must never raise on a malformed
certificate (its own docstring), however large the integers inside it,
and a certificate carrying fields outside the v1 schema is tampered.
Found by fuzzing 19 Dec 2026: a 5001-digit integer anywhere in a
certificate made verify() raise ValueError from detail formatting.
"""

import copy
import json
import subprocess
import sys
import unittest

from proofrange import range_certificate, satisfies_certificate, verify, version_certificate

HUGE = 10 ** 5000


class HugeIntegerCertificateTest(unittest.TestCase):
    def test_huge_int_in_version_claim_is_invalid_not_a_crash(self):
        cert = version_certificate(b"1.2.3")
        cert["version"]["major"] = HUGE
        result = verify("version", [b"1.2.3"], cert)
        self.assertFalse(result["valid"])

    def test_huge_int_in_span_and_partial_is_invalid_not_a_crash(self):
        for path in ("span", "partial"):
            cert = range_certificate(b">=1.2.3 <2.0.0")
            comparator = cert["alternatives"][0]["comparators"][0]
            if path == "span":
                comparator["span"]["scalar_index"] = HUGE
            else:
                comparator["partial"][0] = HUGE
            result = verify("range", [b">=1.2.3 <2.0.0"], cert)
            self.assertFalse(result["valid"], path)

    def test_huge_int_in_rejection_position_is_invalid_not_a_crash(self):
        cert = version_certificate(b"01.2.3")
        cert["position"]["byte_offset"] = HUGE
        result = verify("version", [b"01.2.3"], cert)
        self.assertFalse(result["valid"])

    def test_cli_verify_huge_int_json_exits_1_without_traceback(self):
        cert = version_certificate(b"1.2.3")
        cert["version"]["major"] = HUGE
        # json.dumps of a 5001-digit int hits the same int->str limit;
        # build the hostile JSON text by hand, as an attacker would.
        text = json.dumps(version_certificate(b"1.2.3")).replace(
            '"major": 1', '"major": 1' + "0" * 5000
        )
        proc = subprocess.run(
            [sys.executable, "-m", "proofrange", "verify", "version", "1.2.3", "--json"],
            input=text.encode(), capture_output=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn(b"Traceback", proc.stderr)
        self.assertFalse(json.loads(proc.stdout)["valid"])


class ExtraFieldCertificateTest(unittest.TestCase):
    def test_extra_top_level_field_is_tampered(self):
        for kind, args, cert in [
            ("version", [b"1.2.3"], version_certificate(b"1.2.3")),
            ("version", [b"bad"], version_certificate(b"bad")),
            ("range", [b"^1.0.0"], range_certificate(b"^1.0.0")),
            ("satisfies", [b"1.2.3", b"^1"], satisfies_certificate(b"1.2.3", b"^1")),
            ("satisfies", [b"bad", b"^1"], satisfies_certificate(b"bad", b"^1")),
        ]:
            forged = copy.deepcopy(cert)
            forged["extra_claim"] = "lies"
            self.assertFalse(verify(kind, args, forged)["valid"], kind)

    def test_missing_top_level_field_is_tampered(self):
        cert = version_certificate(b"1.2.3")
        del cert["rules_fired"]
        self.assertFalse(verify("version", [b"1.2.3"], cert)["valid"])


if __name__ == "__main__":
    unittest.main()
