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


class NestedExtraFieldCertificateTest(unittest.TestCase):
    """Exact schema applies at every level, not only the top: an extra
    field smuggled inside version/alternative/comparator/span/bound/
    algebra/witness/position is tampering (fuzz 19 Dec, evening)."""

    def test_extra_nested_field_is_tampered(self):
        cases = []
        cert = version_certificate(b"1.2.3-alpha.1+build.5")
        cases.append(("version", [b"1.2.3-alpha.1+build.5"], cert,
                      lambda c: c["version"]))
        cert = range_certificate(b"^1.2.3 || 1.2.3 - 2.3.4")
        rng = b"^1.2.3 || 1.2.3 - 2.3.4"
        cases += [
            ("range", [rng], cert, lambda c: c["alternatives"][0]),
            ("range", [rng], cert,
             lambda c: c["alternatives"][0]["comparators"][0]),
            ("range", [rng], cert,
             lambda c: c["alternatives"][0]["comparators"][0]["span"]),
            ("range", [rng], cert,
             lambda c: c["alternatives"][0]["comparators"][0]["bounds"][0]),
            ("range", [rng], cert,
             lambda c: c["alternatives"][0]["comparators"][0]["bounds"][0]["version"]),
            ("range", [rng], cert, lambda c: c["alternatives"][0]["algebra"]),
            ("range", [rng], cert,
             lambda c: c["alternatives"][0]["algebra"]["witness"]),
            ("range", [rng], cert,
             lambda c: c["alternatives"][1]["comparators"][0]),
        ]
        cert = satisfies_certificate(b"1.5.0", b"^1.2.3")
        cases += [
            ("satisfies", [b"1.5.0", b"^1.2.3"], cert, lambda c: c["version"]),
            ("satisfies", [b"1.5.0", b"^1.2.3"], cert, lambda c: c["trace"][0]),
            ("satisfies", [b"1.5.0", b"^1.2.3"], cert,
             lambda c: c["trace"][0]["bounds"][0]),
        ]
        cert = version_certificate(b"01.2.3")
        cases.append(("version", [b"01.2.3"], cert, lambda c: c["position"]))
        cert = satisfies_certificate(b"bad", b"^1")
        cases.append(("satisfies", [b"bad", b"^1"], cert,
                      lambda c: c["version_certificate"]["position"]))
        for kind, args, cert, pick in cases:
            forged = copy.deepcopy(cert)
            pick(forged)["extra_claim"] = "lies"
            self.assertFalse(verify(kind, args, forged)["valid"],
                             f"{kind} nested extra at {pick(forged).keys()}")


class StrictJsonTypeCertificateTest(unittest.TestCase):
    """JSON true/1.0 are not the integer 1: type-confused claims that
    Python equality would wave through are tampering."""

    def test_cert_version_must_be_int_one(self):
        for bad in (True, 1.0):
            cert = version_certificate(b"1.2.3")
            cert["cert_version"] = bad
            self.assertFalse(verify("version", [b"1.2.3"], cert)["valid"], bad)

    def test_partial_components_must_be_ints(self):
        for bad in (True, 1.0):
            cert = range_certificate(b"^1.2.3")
            cert["alternatives"][0]["comparators"][0]["partial"][0] = bad
            self.assertFalse(verify("range", [b"^1.2.3"], cert)["valid"], bad)

    def test_trace_booleans_must_be_booleans(self):
        cert = satisfies_certificate(b"1.5.0", b"^1.2.3")
        cert["trace"][0]["bounds"][0]["holds"] = 1.0
        self.assertFalse(
            verify("satisfies", [b"1.5.0", b"^1.2.3"], cert)["valid"])

    def test_rejection_text_is_bounded(self):
        cert = version_certificate(b"01.2.3")
        cert["message"] = "x" * 5000
        self.assertFalse(verify("version", [b"01.2.3"], cert)["valid"])
