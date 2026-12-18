"""Certificate determinism + verifier tamper resistance.
The verifier must catch lies, not just malformed JSON."""

import copy
import unittest

from proofrange import (
    range_certificate,
    satisfies_certificate,
    verify,
    version_certificate,
)
from proofrange.cert import to_json


class TestDeterminism(unittest.TestCase):
    def test_same_input_byte_identical_certificate(self):
        first = to_json(range_certificate(b"^1.2.3-alpha || ~2.0.x"))
        second = to_json(range_certificate(b"^1.2.3-alpha || ~2.0.x"))
        self.assertEqual(first, second)


class TestTamperResistance(unittest.TestCase):
    def assert_invalid(self, kind, inputs, cert):
        result = verify(kind, inputs, cert)
        self.assertFalse(result["valid"], result["checks"])

    def test_flipped_satisfies_verdict_caught(self):
        cert = satisfies_certificate(b"2.0.0", b"^1.2.3")
        cert["verdict"] = "satisfies"
        self.assert_invalid("satisfies", [b"2.0.0", b"^1.2.3"], cert)

    def test_altered_bound_caught(self):
        cert = range_certificate(b"^1.2.3")
        cert["alternatives"][0]["comparators"][0]["bounds"][1]["version"]["major"] = 3
        self.assert_invalid("range", [b"^1.2.3"], cert)

    def test_altered_gate_tuples_caught(self):
        cert = range_certificate(b">=1.2.3-alpha")
        cert["alternatives"][0]["gate_tuples"] = [[1, 5, 0]]
        self.assert_invalid("range", [b">=1.2.3-alpha"], cert)

    def test_moved_rejection_position_caught(self):
        cert = version_certificate(b"01.2.3")
        cert["position"]["scalar_index"] = 3
        cert["position"]["scalar_end"] = 5
        cert["position"]["byte_offset"] = 3
        cert["position"]["byte_end"] = 5
        self.assert_invalid("version", [b"01.2.3"], cert)

    def test_invented_rule_caught(self):
        cert = version_certificate(b"01.2.3")
        cert["rule_id"] = "vibes"
        self.assert_invalid("version", [b"01.2.3"], cert)

    def test_wrong_rule_for_position_caught(self):
        cert = version_certificate(b"01.2.3")
        cert["rule_id"] = "bom_not_allowed"
        self.assert_invalid("version", [b"01.2.3"], cert)

    def test_altered_hash_caught(self):
        cert = version_certificate(b"1.2.3")
        cert["input_sha256"] = "0" * 64
        self.assert_invalid("version", [b"1.2.3"], cert)

    def test_certificate_for_other_input_caught(self):
        cert = version_certificate(b"1.2.3")
        self.assert_invalid("version", [b"1.2.4"], cert)

    def test_fake_algebra_witness_caught(self):
        cert = range_certificate(b"^1.2.3")
        cert["alternatives"][0]["algebra"]["witness"]["version"] = "9.9.9"
        self.assert_invalid("range", [b"^1.2.3"], cert)

    def test_fake_empty_claim_caught(self):
        cert = range_certificate(b"^1.2.3")
        cert["alternatives"][0]["algebra"] = {
            "verdict": "provably_empty",
            "witness": {"lower_bound": ">=1.2.3", "upper_bound": "<2.0.0-0"},
        }
        self.assert_invalid("range", [b"^1.2.3"], cert)

    def test_unknown_hiding_contradiction_caught(self):
        cert = range_certificate(b">=2.0.0 <1.0.0")
        cert["alternatives"][0]["algebra"] = {
            "verdict": "unknown",
            "witness": {"reason": "trust me"},
        }
        self.assert_invalid("range", [b">=2.0.0 <1.0.0"], cert)

    def test_version_components_lying_about_input_caught(self):
        cert = version_certificate(b"1.2.3")
        cert = copy.deepcopy(cert)
        cert["version"]["major"] = 9
        cert["version"]["canonical"] = "9.2.3"
        self.assert_invalid("version", [b"1.2.3"], cert)


if __name__ == "__main__":
    unittest.main()
