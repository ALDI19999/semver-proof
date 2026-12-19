"""Range dialect tests, derived from the desugaring table in SPEC.md s4.
Invalid cases outnumber valid cases on purpose."""

import unittest

from proofrange import range_certificate, verify

# (written range, expected primitive bounds of alternative 0)
DESUGARING = [
    ("1.2.3", ["=1.2.3"]),
    ("=1.2.3", ["=1.2.3"]),
    ("1.2", [">=1.2.0", "<1.3.0-0"]),
    ("1.2.x", [">=1.2.0", "<1.3.0-0"]),
    ("1", [">=1.0.0", "<2.0.0-0"]),
    ("1.x", [">=1.0.0", "<2.0.0-0"]),
    ("*", [">=0.0.0"]),
    ("x", [">=0.0.0"]),
    (">1.2.x", [">=1.3.0"]),
    (">=1.2.x", [">=1.2.0"]),
    ("<1.2.x", ["<1.2.0-0"]),
    ("<=1.2.x", ["<1.3.0-0"]),
    (">1.x", [">=2.0.0"]),
    ("<=1.x", ["<2.0.0-0"]),
    ("^1.2.3", [">=1.2.3", "<2.0.0-0"]),
    ("^0.2.3", [">=0.2.3", "<0.3.0-0"]),
    ("^0.0.3", [">=0.0.3", "<0.0.4-0"]),
    ("^1.2.x", [">=1.2.0", "<2.0.0-0"]),
    ("^0.0.x", [">=0.0.0", "<0.1.0-0"]),
    ("^0.x", [">=0.0.0", "<1.0.0-0"]),
    ("~1.2.3", [">=1.2.3", "<1.3.0-0"]),
    ("~1.2", [">=1.2.0", "<1.3.0-0"]),
    ("~1", [">=1.0.0", "<2.0.0-0"]),
    ("~0.2.3", [">=0.2.3", "<0.3.0-0"]),
    ("1.2.3 - 2.3.4", [">=1.2.3", "<=2.3.4"]),
    ("1.2 - 2.3", [">=1.2.0", "<2.4.0-0"]),
    ("1.2.3 - 2", [">=1.2.3", "<3.0.0-0"]),
    (">= 1.2.3", [">=1.2.3"]),  # operator separated by whitespace
    (">=1.2.3 <2.0.0", [">=1.2.3", "<2.0.0"]),
]

INVALID = [
    ("", "empty_alternative"),
    ("   ", "empty_alternative"),
    ("||", "empty_alternative"),
    ("1.2.3 ||", "empty_alternative"),
    ("|| 1.2.3", "empty_alternative"),
    ("1.2.3 | 2.0.0", "single_pipe"),
    ("1.2.3 ||| 2.0.0", "single_pipe"),
    ("1.2.3,2.0.0", "invalid_character"),
    (">= ", "dangling_operator"),
    (">", "dangling_operator"),
    ("^", "dangling_operator"),
    ("^*", "wildcard_major_not_allowed"),
    ("~x", "wildcard_major_not_allowed"),
    ("1.x.3", "wildcard_before_number"),
    ("1.2.3+build", "build_in_range"),
    ("v1.2.3", "invalid_comparator"),
    ("01.2.3", "leading_zero_core"),
    ("1.2.3-01", "leading_zero_prerelease"),
    ("1.2-alpha", "prerelease_needs_full_version"),
    ("1.x-alpha", "prerelease_needs_full_version"),
    ("- 2.0.0", "dangling_hyphen"),
    ("1.2.3 -", "dangling_hyphen"),
    ("1.0.0 - 2.0.0 >=1.5.0", "hyphen_not_alone"),
    (">=1.5.0 1.0.0 - 2.0.0", "hyphen_not_alone"),
    ("1.2.3.4", "too_many_core_components"),
    (">=1.2.3 <", "dangling_operator"),
    ("==1.2.3", "invalid_comparator"),
    ("=!1.2.3", "invalid_comparator"),
    ("1.2.3 - 2.0.0 - 3.0.0", "hyphen_not_alone"),
    (" || ".join(["1.0.0"] * 17), "too_many_alternatives"),
    (" ".join([">=1.0.0"] * 65), "too_many_comparators"),
    ("1.2.3 ", "invalid_comparator"),  # non-breaking space is not a separator
    ("^1.2.3 || ^", "dangling_operator"),
]


def bounds_of(cert, alternative=0):
    return [
        bound["op"] + bound["version"]["canonical"]
        for comp in cert["alternatives"][alternative]["comparators"]
        for bound in comp["bounds"]
    ]


class TestDesugaring(unittest.TestCase):
    def test_desugaring_table_from_spec(self):
        for written, expected in DESUGARING:
            with self.subTest(written=written):
                cert = range_certificate(written.encode())
                self.assertEqual(cert["verdict"], "accepted")
                self.assertEqual(bounds_of(cert), expected)
                self.assertTrue(verify("range", [written.encode()], cert)["valid"])

    def test_or_alternatives_each_desugared(self):
        cert = range_certificate(b"^1.2.3 || ^3.0.0")
        self.assertEqual(bounds_of(cert, 0), [">=1.2.3", "<2.0.0-0"])
        self.assertEqual(bounds_of(cert, 1), [">=3.0.0", "<4.0.0-0"])


class TestInvalidRanges(unittest.TestCase):
    def test_invalid_ranges_rejected_with_named_rule(self):
        for text, rule in INVALID:
            with self.subTest(text=text, rule=rule):
                cert = range_certificate(text.encode())
                self.assertEqual(cert["verdict"], "rejected")
                self.assertEqual(cert["rule_id"], rule)
                self.assertTrue(verify("range", [text.encode()], cert)["valid"])

    def test_invalid_cases_outnumber_valid_cases(self):
        self.assertGreaterEqual(len(INVALID), len(DESUGARING))


class TestAlgebra(unittest.TestCase):
    def algebra(self, written):
        cert = range_certificate(written.encode())
        self.assertEqual(cert["verdict"], "accepted")
        self.assertTrue(verify("range", [written.encode()], cert)["valid"])
        return cert["alternatives"][0]["algebra"]

    def test_provably_empty_with_contradiction_witness(self):
        for written in (">=2.0.0 <1.0.0", "=1.2.3 =1.2.4",
                        ">1.2.3 <=1.2.3", "<1.0.0 >=1.0.0"):
            with self.subTest(written=written):
                algebra = self.algebra(written)
                self.assertEqual(algebra["verdict"], "provably_empty")
                self.assertIn("lower_bound", algebra["witness"])
                self.assertIn("upper_bound", algebra["witness"])

    def test_provably_non_empty_with_witness_version(self):
        algebra = self.algebra("^1.2.3")
        self.assertEqual(algebra["verdict"], "provably_non_empty")
        self.assertEqual(algebra["witness"]["version"], "1.2.3")

    def test_prerelease_window_witness_found(self):
        algebra = self.algebra(">1.0.0-alpha <1.0.0")
        self.assertEqual(algebra["verdict"], "provably_non_empty")

    def test_unknown_is_honest_not_claimed(self):
        # Only prereleases lie between, and the gate excludes them; the
        # bound-pair test cannot prove emptiness, so we must not claim it.
        algebra = self.algebra(">1.0.0 <1.0.1")
        self.assertEqual(algebra["verdict"], "unknown")


if __name__ == "__main__":
    unittest.main()
