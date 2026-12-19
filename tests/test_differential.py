"""Differential corpus against the npm oracle.

The fixture (tests/differential_fixture.json) records node-semver's
satisfies() verdict for 2,333 version/range pairs, generated once during
the build window from the semver package bundled with npm. The test itself
needs no Node and no network: it asserts ProofRange agrees with the oracle
on every pair. Intentional deviations (empty range, build metadata in a
comparator, v prefix, wildcard before a number) are not in the corpus; they are named in SPEC.md s4
and covered by test_range.py.
"""

import json
import pathlib
import unittest

from proofrange import satisfies_certificate

FIXTURE = pathlib.Path(__file__).with_name("differential_fixture.json")


class TestDifferentialCorpus(unittest.TestCase):
    def test_agrees_with_node_semver_oracle(self):
        cases = json.loads(FIXTURE.read_text())
        self.assertGreaterEqual(len(cases), 1000)
        for version, range_text, expected in cases:
            with self.subTest(version=version, range=range_text):
                cert = satisfies_certificate(version.encode(), range_text.encode())
                self.assertEqual(cert["verdict"] == "satisfies", expected)


if __name__ == "__main__":
    unittest.main()
