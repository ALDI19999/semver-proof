"""Version grammar tests, derived from SPEC.md section 3 and SemVer 2.0.0.
Invalid cases outnumber valid cases on purpose (Precision lane)."""

import unittest

from proofrange import verify, version_certificate
from proofrange.version import compare, parse_version

VALID = [
    "0.0.0",
    "1.2.3",
    "10.20.30",
    "1.0.0-alpha",
    "1.0.0-alpha.1",
    "1.0.0-0.3.7",
    "1.0.0-x-y-z.-",
    "1.0.0-alpha+001",
    "1.0.0+21AF26D3",
    "1.0.0-rc.1+build.123",
    "999999999999999.0.0",
]

# (input, expected rule_id) — the name of each case is its edge case.
INVALID = [
    ("", "empty_input"),
    ("v1.2.3", "expected_digit"),
    ("1.2", "missing_core_component"),
    ("1", "missing_core_component"),
    ("1.2.3.4", "too_many_core_components"),
    ("01.2.3", "leading_zero_core"),
    ("1.02.3", "leading_zero_core"),
    ("1.2.03", "leading_zero_core"),
    ("1..3", "empty_core_component"),
    (".1.2", "empty_core_component"),
    ("1.2.", "empty_core_component"),
    ("-1.2.3", "expected_digit"),
    ("+1.2.3", "expected_digit"),
    ("1.2.3-", "empty_prerelease_identifier"),
    ("1.2.3-alpha..1", "empty_prerelease_identifier"),
    ("1.2.3-alpha.01", "leading_zero_prerelease"),
    ("1.2.3-01", "leading_zero_prerelease"),
    ("1.2.3+", "empty_build_identifier"),
    ("1.2.3+meta..x", "empty_build_identifier"),
    ("1.2.3+meta+more", "invalid_character"),
    (" 1.2.3", "whitespace_not_allowed"),
    ("1.2.3 ", "whitespace_not_allowed"),
    ("1. 2.3", "whitespace_not_allowed"),
    ("1.2.3-alpha_1", "invalid_character"),
    ("1.2.3-alpha beta", "whitespace_not_allowed"),
    ("１.2.3", "expected_digit"),  # full-width digit is not normalised
    ("1.2.x", "expected_digit"),
    ("9999999999999999.0.0", "number_too_large"),
    ("1.2.3-" + "a" * 65, "identifier_too_long"),
    ("1.2.3-" + ".".join(["a"] * 33), "too_many_identifiers"),
    ("1.2.3-" + "1" * 16, "number_too_large"),
    ("1,2,3", "expected_dot"),
    ("1.2.3\n", "control_character"),
    ("\ufeff1.2.3", "bom_not_allowed"),
    ("1.2.3\u202e", "bidi_control_character"),
    ("1.2.3\u200b", "zero_width_character"),
    ("1.2.3\x00", "control_character"),
]


class TestValidVersions(unittest.TestCase):
    def test_valid_versions_accepted_and_certificate_verifies(self):
        for text in VALID:
            with self.subTest(text=text):
                cert = version_certificate(text.encode())
                self.assertEqual(cert["verdict"], "accepted")
                self.assertEqual(cert["version"]["canonical"], text)
                self.assertTrue(verify("version", [text.encode()], cert)["valid"])

    def test_build_metadata_preserved_but_ignored_for_precedence(self):
        self.assertEqual(
            compare(parse_version("1.0.0+build.1"), parse_version("1.0.0+build.2")),
            0,
        )


class TestInvalidVersions(unittest.TestCase):
    def test_invalid_versions_rejected_with_named_rule(self):
        for text, rule in INVALID:
            with self.subTest(text=text, rule=rule):
                cert = version_certificate(text.encode())
                self.assertEqual(cert["verdict"], "rejected")
                self.assertEqual(cert["rule_id"], rule)
                self.assertTrue(verify("version", [text.encode()], cert)["valid"])

    def test_invalid_cases_outnumber_valid_cases(self):
        self.assertGreaterEqual(len(INVALID), len(VALID))

    def test_rejection_position_is_byte_and_scalar_exact(self):
        # 'é' is 2 UTF-8 bytes, 1 scalar: positions must report both units.
        cert = version_certificate("1.2.3-é".encode())
        self.assertEqual(cert["verdict"], "rejected")
        position = cert["position"]
        self.assertEqual(position["scalar_index"], 6)
        self.assertEqual(position["byte_offset"], 6)
        self.assertEqual(position["byte_end"], 8)


class TestPrecedence(unittest.TestCase):
    def test_semver_spec_section_11_chain(self):
        chain = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
        ]
        versions = [parse_version(text) for text in chain]
        for lower, higher in zip(versions, versions[1:]):
            self.assertEqual(compare(lower, higher), -1)
            self.assertEqual(compare(higher, lower), 1)
            self.assertEqual(compare(lower, lower), 0)

    def test_numeric_prerelease_ranks_below_alphanumeric(self):
        self.assertEqual(
            compare(parse_version("1.0.0-1"), parse_version("1.0.0-alpha")), -1
        )


if __name__ == "__main__":
    unittest.main()
