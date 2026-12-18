"""Satisfaction tests: npm range semantics as pinned in SPEC.md s4,
especially the prerelease gate and the 0.x caret rules."""

import unittest

from proofrange import satisfies_certificate, verify

# (version, range, satisfies?)
CASES = [
    ("1.2.3", "^1.2.3", True),
    ("1.2.4", "^1.2.3", True),
    ("2.0.0", "^1.2.3", False),
    ("1.2.2", "^1.2.3", False),
    ("0.2.4", "^0.2.3", True),
    ("0.3.0", "^0.2.3", False),
    ("0.0.3", "^0.0.3", True),
    ("0.0.4", "^0.0.3", False),
    ("0.0.9", "^0.0.x", True),
    ("0.1.0", "^0.0.x", False),
    ("0.9.9", "^0.x", True),
    ("1.0.0", "^0.x", False),
    ("1.2.3-beta.2", "^1.2.3-alpha", True),
    ("1.2.4-beta.2", "^1.2.3-alpha", False),  # gate: tuple 1.2.4 not written
    ("2.0.0-alpha", "^1.2.3-alpha", False),
    ("1.2.9", "~1.2.3", True),
    ("1.3.0", "~1.2.3", False),
    ("1.2.9", "~1.2", True),
    ("1.3.0", "~1.2", False),
    ("1.9.9", "~1", True),
    ("2.0.0", "~1", False),
    ("0.2.9", "~0.2.3", True),
    ("0.3.0", "~0.2.3", False),
    ("1.2.9", "1.2.x", True),
    ("1.3.0", "1.2.x", False),
    ("1.9.0", "1.x", True),
    ("9.9.9", "*", True),
    ("1.0.0-alpha", "*", False),  # gate: * does not match prereleases
    ("1.2.3-beta", ">=1.2.3-alpha", True),
    ("1.2.4-alpha", ">=1.2.3-alpha", False),  # gate
    ("1.2.4", ">=1.2.3-alpha", True),
    ("1.5.0-alpha", ">=1.2.3-alpha <2.0.0", False),  # gate, bounds pass
    ("2.3.4", "1.2.3 - 2.3.4", True),
    ("2.3.5", "1.2.3 - 2.3.4", False),
    ("1.2.2", "1.2.3 - 2.3.4", False),
    ("2.3.9", "1.2 - 2.3", True),
    ("2.4.0", "1.2 - 2.3", False),
    ("1.2.0", "1.2 - 2.3", True),
    ("1.3.0", ">1.2.x", True),
    ("1.2.9", ">1.2.x", False),
    ("1.2.9", "<=1.2.x", True),
    ("1.3.0", "<=1.2.x", False),
    ("1.1.9", "<1.2.x", True),
    ("1.2.0", "<1.2.x", False),
    ("1.2.0", ">=1.2.x", True),
    ("3.1.0", "^1.2.3 || ^3.0.0", True),
    ("2.0.0", "^1.2.3 || ^3.0.0", False),
    ("1.2.3+build", "=1.2.3", True),  # build ignored for precedence
    ("1.0.0-alpha", "<1.0.0", False),  # gate: no prerelease comparator
    ("1.0.0-alpha", "<1.0.0-alpha.1", True),
    ("1.2.3", ">= 1.2.3", True),
    ("1.2.3-2.3.4", "1.2.3-2.3.4", True),  # one exact version, not a hyphen range
]


class TestSatisfies(unittest.TestCase):
    def test_satisfaction_cases(self):
        for version, range_text, expected in CASES:
            with self.subTest(version=version, range=range_text):
                cert = satisfies_certificate(version.encode(), range_text.encode())
                self.assertEqual(
                    cert["verdict"], "satisfies" if expected else "does_not_satisfy"
                )
                result = verify(
                    "satisfies", [version.encode(), range_text.encode()], cert
                )
                self.assertTrue(result["valid"], result["checks"])

    def test_trace_names_the_gate_decision(self):
        cert = satisfies_certificate(b"1.5.0-alpha", b">=1.2.3-alpha <2.0.0")
        trace = cert["trace"][0]
        self.assertTrue(trace["bounds_ok"])
        self.assertFalse(trace["gate_ok"])
        self.assertIn("1, 5, 0", trace["gate_reason"])

    def test_invalid_version_part_is_named(self):
        cert = satisfies_certificate(b"v1.2.3", b"^1.0.0")
        self.assertEqual(cert["verdict"], "rejected")
        self.assertEqual(cert["rejected_part"], "version")
        self.assertTrue(verify("satisfies", [b"v1.2.3", b"^1.0.0"], cert)["valid"])

    def test_invalid_range_part_is_named(self):
        cert = satisfies_certificate(b"1.2.3", b"1.2.3 | 2.0.0")
        self.assertEqual(cert["verdict"], "rejected")
        self.assertEqual(cert["rejected_part"], "range")
        self.assertTrue(
            verify("satisfies", [b"1.2.3", b"1.2.3 | 2.0.0"], cert)["valid"]
        )


if __name__ == "__main__":
    unittest.main()
