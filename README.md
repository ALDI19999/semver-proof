# ProofRange — a SemVer parser that proves its rejections

**Code Olympics Winter 2026 · Precision lane** · solo entry by ALDI FERDIANSYAH

Most parsers answer "invalid". ProofRange answers with evidence: every input —
valid version, valid range, satisfaction question, or hostile garbage — ends in
a deterministic, machine-checkable **certificate**. Accepted ranges carry their
desugared primitive bounds and a three-valued algebra verdict (provably empty
with the contradicting bound pair, provably non-empty with a witness version,
or honestly `unknown`). Rejections carry a stable rule id and the exact
position in **both** UTF-8 byte offset and Unicode scalar index.

And the certificate does not have to be trusted: `verify` re-derives the
verdict with an independent implementation (its own ordering, its own
desugaring table, interval arithmetic, per-rule witness predicates) that
shares no parser code with the producer. Flip a verdict, move a position,
alter a bound, drop a comparator, rewrite a partial so the
claims agree with each other but not with the input — verification fails,
because the verifier re-reads each comparator's source text at its span
and checks the spans cover the whole range.

## Run it

Python 3.10+, standard library only, no installation, no network.

```bash
python3 -m proofrange version 1.2.3-alpha.1+build.5
python3 -m proofrange version 01.2.3            # rejected, with certificate
python3 -m proofrange range '^0.0.3 || ~1.2.x'
python3 -m proofrange satisfies 1.5.0-alpha '>=1.2.3-alpha <2.0.0'
python3 -m proofrange range '>1.0.0 <1.0.1'    # algebra: unknown, not claimed
python3 -m proofrange version 01.2.3 --json > cert.json
python3 -m proofrange verify version 01.2.3 < cert.json
printf '\xff\xfe' | python3 -m proofrange version --stdin --json
```

Exit codes: `0` accepted / satisfies / certificate valid · `1` rejected /
does not satisfy / certificate invalid · `2` usage error. `--json` prints
exactly one JSON object.

## Run the tests (one command)

```bash
python3 -m unittest discover -s tests
```

## What it decides

- **Versions**: strict Semantic Versioning 2.0.0. No `v` prefix, no partial
  versions, no leading zeros, build metadata preserved and ignored for
  precedence (§11 ordering, including the spec's own example chain).
- **Ranges**: one locked dialect — the npm/node-semver range language pinned
  in [SPEC.md](SPEC.md) §4: comparators, `^`/`~` (including the `0.x` rules),
  x-ranges, hyphen ranges, `||` alternatives, and npm's prerelease gate
  (`*` does not match `1.0.0-alpha`; `>=1.2.3-alpha <2.0.0` does not match
  `1.5.0-alpha`).
- **Hostile input**: a byte-level gate runs before the grammar — 4096-byte
  limit, strict UTF-8, no BOM, no NUL/control/bidi/zero-width characters,
  full-width digits rejected at their exact position, never normalised.
  There is no shrinker in the runtime, so hostile input fails fast;
  shrinking lives in the test suite with fixed seeds.

Named deviations from npm (loud rejection instead of silent guessing, each
one a tested edge case): empty range/alternative, build metadata in a range
comparator, `v` prefix, `^*`/`~x`, wildcard before a number (`1.x.3`,
`x.2.x`), single `|`, commas, and a `*`
alternative swallowing its siblings (npm collapses `* || 1.2.3-alpha`
to `*`; here each alternative keeps its own prerelease gate). Full list
with rationale: SPEC.md §4.

Not handled, on purpose: other range dialects (Cargo, RubyGems, Maven),
version coercion (`1.2` → `1.2.0`), and inputs over 4096 bytes. Each is
rejected with a named rule rather than approximated.

## Claims and the tests behind them

| Claim | Test |
|---|---|
| Spec §11 precedence chain holds | `test_semver_spec_section_11_chain` |
| Invalid cases outnumber valid, each with a named rule | `test_invalid_cases_outnumber_valid_cases`, `test_invalid_versions_rejected_with_named_rule`, `test_invalid_ranges_rejected_with_named_rule` |
| Desugaring matches the SPEC table (`^0.0.3`, `>1.2.x`, hyphen partials…) | `test_desugaring_table_from_spec` |
| Prerelease gate decides satisfaction, trace names it | `test_satisfaction_cases`, `test_trace_names_the_gate_decision` |
| Algebra verdicts are witnessed; `unknown` is honest | `test_provably_empty_with_contradiction_witness`, `test_provably_non_empty_with_witness_version`, `test_unknown_is_honest_not_claimed`, `test_successor_window_is_provably_empty`, `test_less_or_greater_than_wildcard_is_empty_like_npm` |
| Tampered certificates fail verification | `TestTamperResistance`, `TestCertificateBinding` |
| Hostile certificates (5001-digit integers, extra/missing fields at any nesting level, JSON true/1.0 type confusion) are invalid, never a crash | `HugeIntegerCertificateTest`, `ExtraFieldCertificateTest`, `NestedExtraFieldCertificateTest`, `StrictJsonTypeCertificateTest` |
| Hostile bytes end in structured rejection, no traceback | `test_hostile_bytes_rejected_with_named_rule`, `test_json_mode_is_one_object_no_traceback` |
| Producer's own certificate always verifies, even for a 4096-char offending token or a trailing-dot prerelease; stdin is hashed/counted whole, never truncated | `test_trailing_dot_prerelease_span_stays_inside_input`, `test_long_offending_token_message_and_excerpt_bounded`, `test_oversize_stdin_hash_and_count_describe_whole_stream` |
| Seeded mutations never crash and always verify | `test_version_mutations`, `test_range_mutations`, `test_random_bytes` |
| Shrinker (tests only) preserves the rule, locally minimal | `test_shrink_preserves_rule_and_is_locally_minimal` |
| Certificates are deterministic | `test_same_input_byte_identical_certificate` |
| Positions are byte- and scalar-exact | `test_rejection_position_is_byte_and_scalar_exact` |
| Satisfaction agrees with the npm oracle on 3,113 pairs | `test_agrees_with_node_semver_oracle` |
| Algebra verdicts are sound against satisfaction itself (seeded corpus: every witness satisfies, no sampled version satisfies a provably-empty range) | `test_witness_satisfies_and_empty_satisfies_nothing_sampled` |
| Resource limits are exact at the boundary (16 alternatives / 64 comparators / 32 identifiers accepted, one more rejected by name) | `test_at_the_limit_the_grammar_decides`, `test_one_past_the_limit_names_the_limit_rule` |
| Hostile Unicode (bidi, zero-width, BOM, full-width digits, astral plane) rejected with a named rule; a tab separates comparators in ranges but is rejected in versions | `test_named_rule_and_certificate_verifies` |
| Certificates are byte-identical under any `PYTHONHASHSEED`; trace order is part of the claim | `test_certificate_bytes_do_not_depend_on_hash_seed`, `test_reversed_trace_fails_verification` |
| Algebra witnesses stay inside the grammar limits (32 identifiers, 64-char identifiers) and verify; non-UTF-8 argv is hashed/positioned as the raw bytes typed; oversize is rejected at byte 4096 even when a multibyte character crosses it; a closed stdout and `--json` usage errors stay structured | `test_witness_never_has_33_prerelease_identifiers`, `test_long_identifier_witness_verifies`, `test_prerelease_prefix_witness_found_and_unknown_audited`, `test_non_utf8_argv_hash_and_position_are_the_raw_bytes`, `test_multibyte_char_crossing_gate_rejected_at_byte_4096`, `test_broken_pipe_is_exit_1_without_traceback`, `test_json_usage_errors_are_one_json_object` |
| Output encoding cannot break the contract: on an ASCII stdout a rejection keeps its named rule/position, a VALID certificate still exits 0, and `--help` still exits 0 | `test_rejection_keeps_named_rule_and_position`, `test_valid_certificate_verifies_exit_0`, `test_help_is_exit_0` |

## Decisions

- **Spec before code.** [SPEC.md](SPEC.md) was committed first and is the
  oracle; tests derive from it, not from observed output.
- **One dialect, pinned.** Range syntax is where SemVer tools silently
  disagree; locking one dialect and naming every deviation turns ambiguity
  into tested behaviour.
- **Proof-carrying results.** The certificate is the product: bounds, gate
  tuples, spans, rule ids — enough for a sceptic to re-derive the verdict
  without trusting (or reading) the parser.
- **Three-valued algebra.** Claiming "empty" needs a contradiction pair;
  claiming "non-empty" needs a witness version. Anything else is `unknown`.
- **Fail fast, shrink offline.** No runtime shrinker: a hostile input can
  never make the program search. The shrinker runs in tests, seeded.
- **Standard library only.** A judge's clean checkout needs nothing but
  Python 3; there is no dependency to break.

## How AI tools were used

Built during the 72-hour window with an AI coding assistant (Muse) as the
primary builder, directed by the entrant: lane choice, the
proof-carrying-certificate concept, the locked dialect, and the
no-runtime-shrinker / independent-verifier design were set in a written
brief before kickoff (including a pre-kickoff design review with a second AI
model in Google AI Studio, whose corrections — shrinker out of the runtime,
independent verifier, explicit position contract — were adopted). All code
was written inside the window; the commit history shows the build. Every
claim in this README points at a test the entrant can run and explain.
