"""Seeded property tests. Fixed seed: failures reproduce byte for byte.
The shrinker lives here, in the test suite only — never in the runtime,
where hostile input must fail fast (SPEC.md s1)."""

import random
import unittest

from proofrange import range_certificate, verify, version_certificate
from proofrange.version import compare, parse_version

SEED = 20261219
ALPHABET = "0123456789.xX*+-|^~<>= \t,abzé"


def mutate(rng, text):
    chars = list(text)
    for _ in range(rng.randint(1, 3)):
        action = rng.choice(("insert", "delete", "replace"))
        if not chars:
            action = "insert"
        index = rng.randrange(len(chars) + (1 if action == "insert" else 0))
        if action == "insert":
            chars.insert(index, rng.choice(ALPHABET))
        elif action == "delete":
            del chars[index]
        else:
            chars[index] = rng.choice(ALPHABET)
    return "".join(chars)


def shrink(text, rule_of):
    """Greedy deletion shrinker preserving the rejection rule."""
    target = rule_of(text)
    assert target is not None
    changed = True
    while changed:
        changed = False
        for index in range(len(text)):
            candidate = text[:index] + text[index + 1:]
            if candidate and rule_of(candidate) == target:
                text = candidate
                changed = True
                break
    return text


def version_rule(text):
    cert = version_certificate(text.encode())
    return cert.get("rule_id") if cert["verdict"] == "rejected" else None


class TestMutationsNeverCrashAndAlwaysVerify(unittest.TestCase):
    def test_version_mutations(self):
        rng = random.Random(SEED)
        seeds = ["1.2.3", "1.0.0-alpha.1+build", "0.0.4", "10.20.30-rc.2"]
        for _ in range(600):
            text = mutate(rng, rng.choice(seeds))
            data = text.encode()
            cert = version_certificate(data)
            result = verify("version", [data], cert)
            self.assertTrue(result["valid"], (text, cert, result["checks"]))

    def test_range_mutations(self):
        rng = random.Random(SEED + 1)
        seeds = ["^1.2.3", ">=1.2.3-alpha <2.0.0", "1.2.x || ~3.0.0",
                 "1.2.3 - 2.3.4", "*"]
        for _ in range(600):
            text = mutate(rng, rng.choice(seeds))
            data = text.encode()
            cert = range_certificate(data)
            result = verify("range", [data], cert)
            self.assertTrue(result["valid"], (text, cert, result["checks"]))

    def test_random_bytes(self):
        rng = random.Random(SEED + 2)
        for _ in range(300):
            data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 40)))
            cert = version_certificate(data)
            result = verify("version", [data], cert)
            self.assertTrue(result["valid"], (data, cert, result["checks"]))


class TestOrderingProperties(unittest.TestCase):
    def test_antisymmetry_and_reflexivity(self):
        rng = random.Random(SEED + 3)
        pool = []
        for _ in range(80):
            major, minor, patch = (rng.randrange(4) for _ in range(3))
            pre = rng.choice(("", "-alpha", "-alpha.1", "-beta.11", "-rc.1", "-0"))
            pool.append(parse_version(f"{major}.{minor}.{patch}{pre}"))
        for left in pool:
            self.assertEqual(compare(left, left), 0)
            for right in pool:
                self.assertEqual(compare(left, right), -compare(right, left))


class TestShrinker(unittest.TestCase):
    def test_shrink_preserves_rule_and_is_locally_minimal(self):
        shrunk = shrink("01.2.3", version_rule)
        self.assertEqual(len(shrunk), 2)
        self.assertTrue(shrunk.isdigit() and shrunk[0] == "0")
        self.assertEqual(version_rule(shrunk), "leading_zero_core")
        for index in range(len(shrunk)):
            candidate = shrunk[:index] + shrunk[index + 1:]
            self.assertNotEqual(version_rule(candidate), "leading_zero_core")

    def test_shrink_whitespace_case(self):
        shrunk = shrink("  1.2.3  ", version_rule)
        self.assertEqual(version_rule(shrunk), "whitespace_not_allowed")
        self.assertLessEqual(len(shrunk), 2)


if __name__ == "__main__":
    unittest.main()
