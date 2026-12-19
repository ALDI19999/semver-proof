"""Algebra soundness, exact resource limits, and hostile Unicode.

Checkpoint pass (hour 24): the algebra verdicts are checked against the
satisfaction decision itself, not just against hand-picked examples — a
``provably_non_empty`` witness must actually satisfy its range, and a
single-alternative ``provably_empty`` range must satisfy no sampled
version. Limits are pinned at the exact boundary (at the limit the
grammar decides; one past it the named limit rule fires), so a silent
off-by-one in either direction fails here. Invalid cases outnumber
valid ones, each invalid case naming its rule.
"""

import copy
import os
import random
import subprocess
import sys
import unittest

from proofrange import (
    range_certificate,
    satisfies_certificate,
    verify,
    version_certificate,
)

SEED = 20261220

# (input, rule_id) — every row must reject with exactly this rule and the
# rejection certificate must verify.
INVALID_UNICODE = [
    ("1.2.3\u0301", "invalid_character"),   # combining acute after patch
    ("\u202e1.2.3", "bidi_control_character"),  # right-to-left override
    ("1.2.3\u200b", "zero_width_character"),  # zero-width space
    ("\ufeff1.2.3", "bom_not_allowed"),       # byte order mark
    ("\uff11.2.3", "expected_digit"),         # full-width digit, not normalised
    ("1.2.3-\U0001f600", "invalid_character"),  # astral-plane emoji
    ("1.2.3-\u00e9", "invalid_character"),    # non-ASCII letter in prerelease
    ("\u00a01.2.3", "expected_digit"),        # no-break space is not whitespace
    ("1.2.3\u00a0", "invalid_character"),
    ("1\u20092.3", "expected_dot"),           # thin space inside the core
    ("1.2.3\r\n", "control_character"),
    ("\t1.2.3", "whitespace_not_allowed"),
    ("1.2.3\t", "whitespace_not_allowed"),
]

VALID_AT_LIMIT = [
    " || ".join(["1.0.0"] * 16),            # MAX_ALTERNATIVES
    " ".join([">=1.0.0"] * 64),             # MAX_COMPARATORS
    "1.0.0-" + ".".join(["a"] * 32),        # MAX_IDENTIFIERS prerelease
    "1.0.0+" + ".".join(["a"] * 32),        # MAX_IDENTIFIERS build
    "1.0.0-" + "a" * 64,                    # MAX_IDENTIFIER_CHARS
]

INVALID_PAST_LIMIT = [
    (" || ".join(["1.0.0"] * 17), "too_many_alternatives"),
    (" ".join([">=1.0.0"] * 65), "too_many_comparators"),
    ("1.0.0-" + ".".join(["a"] * 33), "too_many_identifiers"),
    ("1.0.0+" + ".".join(["a"] * 33), "too_many_identifiers"),
    ("1.0.0-" + "a" * 65, "identifier_too_long"),
]


class TestAlgebraSoundness(unittest.TestCase):
    def test_witness_satisfies_and_empty_satisfies_nothing_sampled(self):
        rng = random.Random(SEED)
        ops = ["", ">", ">=", "<", "<=", "=", "^", "~"]
        parts = ["0.0.0", "0.0.3", "0.1.0", "1.0.0", "1.2.3", "1.2.x",
                 "1.x", "*", "2.0.0", "1.2.3-alpha", "0.0.x", "x"]
        samples = ["0.0.0-0", "0.0.0", "0.0.3", "0.0.4", "0.1.0",
                   "1.0.0-alpha", "1.0.0", "1.2.3-alpha", "1.2.3",
                   "1.2.4", "1.9.9", "2.0.0", "3.0.0"]
        witnessed = emptied = 0
        for _ in range(800):
            text = " ".join(rng.choice(ops) + rng.choice(parts)
                            for _ in range(rng.randint(1, 3)))
            if rng.random() < 0.3:
                text += " || " + rng.choice(ops) + rng.choice(parts)
            cert = range_certificate(text.encode())
            self.assertTrue(verify("range", [text.encode()], cert)["valid"],
                            text)
            if cert["verdict"] != "accepted":
                continue
            for alternative in cert["alternatives"]:
                algebra = alternative["algebra"]
                if algebra["verdict"] == "provably_non_empty":
                    witnessed += 1
                    witness = algebra["witness"]["version"]
                    decision = satisfies_certificate(witness.encode(),
                                                     text.encode())
                    self.assertEqual(decision["verdict"], "satisfies",
                                     f"witness {witness} vs {text!r}")
                elif (algebra["verdict"] == "provably_empty"
                      and len(cert["alternatives"]) == 1):
                    emptied += 1
                    for sample in samples:
                        decision = satisfies_certificate(sample.encode(),
                                                         text.encode())
                        self.assertNotEqual(
                            decision["verdict"], "satisfies",
                            f"empty {text!r} but {sample} satisfies")
        # The seeded corpus must actually exercise both verdicts, or the
        # assertions above prove nothing.
        self.assertGreater(witnessed, 100)
        self.assertGreater(emptied, 50)


class TestExactLimits(unittest.TestCase):
    def test_at_the_limit_the_grammar_decides(self):
        for text in VALID_AT_LIMIT:
            for make, kind in ((version_certificate, "version"),
                               (range_certificate, "range")):
                cert = make(text.encode())
                self.assertTrue(verify(kind, [text.encode()], cert)["valid"],
                                (kind, text[:40]))
            accepted = (range_certificate(text.encode())["verdict"]
                        == "accepted"
                        or version_certificate(text.encode())["verdict"]
                        == "accepted")
            self.assertTrue(accepted, text[:40])

    def test_one_past_the_limit_names_the_limit_rule(self):
        for text, rule in INVALID_PAST_LIMIT:
            certs = [version_certificate(text.encode()),
                     range_certificate(text.encode())]
            self.assertIn(rule, [c.get("rule_id") for c in certs], text[:40])
            for cert, kind in zip(certs, ("version", "range")):
                self.assertTrue(verify(kind, [text.encode()], cert)["valid"],
                                (kind, text[:40]))

    def test_invalid_cases_outnumber_valid_cases(self):
        self.assertGreater(len(INVALID_UNICODE) + len(INVALID_PAST_LIMIT),
                           len(VALID_AT_LIMIT))


class TestHostileUnicode(unittest.TestCase):
    def test_named_rule_and_certificate_verifies(self):
        for text, rule in INVALID_UNICODE:
            cert = version_certificate(text.encode())
            self.assertEqual(cert["verdict"], "rejected", repr(text))
            self.assertEqual(cert["rule_id"], rule, repr(text))
            self.assertTrue(
                verify("version", [text.encode()], cert)["valid"], repr(text))
            range_cert = range_certificate(text.encode())
            if "\t" in text:
                # A tab is a comparator separator in the range dialect, so
                # the range parser accepts what the version parser rejects;
                # that difference is deliberate and pinned here.
                self.assertEqual(range_cert["verdict"], "accepted", repr(text))
            else:
                self.assertEqual(range_cert["verdict"], "rejected", repr(text))
            self.assertTrue(
                verify("range", [text.encode()], range_cert)["valid"],
                repr(text))


class TestTraceOrderIsPartOfTheClaim(unittest.TestCase):
    def test_reversed_trace_fails_verification(self):
        # Two alternatives, neither satisfied: the trace has two entries
        # and their order is part of what the certificate claims.
        text = b">=1.0.0 <2.0.0 || >=3.0.0 <4.0.0"
        cert = satisfies_certificate(b"2.5.0", text)
        self.assertEqual(len(cert["trace"]), 2)
        tampered = copy.deepcopy(cert)
        tampered["trace"].reverse()
        self.assertFalse(
            verify("satisfies", [b"2.5.0", text], tampered)["valid"])


class TestDeterministicAcrossHashSeeds(unittest.TestCase):
    def test_certificate_bytes_do_not_depend_on_hash_seed(self):
        # Gate tuples are collected through a set internally; the emitted
        # certificate must still be byte-identical under any PYTHONHASHSEED.
        outputs = []
        for seed in ("1", "42"):
            env = dict(os.environ, PYTHONHASHSEED=seed)
            done = subprocess.run(
                [sys.executable, "-m", "proofrange", "range",
                 ">=1.0.0-alpha >=2.0.0-beta <3.0.0", "--json"],
                capture_output=True, env=env, check=True)
            outputs.append(done.stdout)
        self.assertEqual(outputs[0], outputs[1])


if __name__ == "__main__":
    unittest.main()
