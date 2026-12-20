# ProofRange — locked specification (v1)

Code Olympics Winter 2026, **Precision** lane. Written at kickoff, before feature
code. This document is the oracle: tests are derived from it, and where behaviour
deviates from other tools the deviation is named here on purpose.

## 1. What the program decides

Three questions, each answered with a machine-checkable certificate:

1. `version <input>` — is this a strict Semantic Versioning 2.0.0 version?
2. `range <input>` — is this a valid range in the one locked dialect below,
   and what does it mean (normalised bounds, emptiness verdict)?
3. `satisfies <version> <range>` — does the version satisfy the range,
   with a per-comparator trace?

A fourth command, `verify`, checks a certificate **independently**: the verifier
shares no parser code with the producer. It re-derives the verdict from the
certificate's structured claims (bounds, gate tuples, spans, rule ids) using
interval arithmetic and rule-witness predicates, and rejects tampered or
inconsistent certificates.

Every input ends in exactly one of: an accepted result with certificate, or a
structured rejection with certificate. No input produces a traceback, a hang,
or an unbounded allocation. There is no shrinker in the runtime (shrinking is
a test-suite tool only, with fixed seeds), so hostile input fails fast.

## 2. Input gate (applies before any grammar)

- Input is bytes. Maximum **4096 bytes**; longer input is rejected
  (`input_too_large`) at byte 4096 without decoding the rest.
- Bytes must be strict UTF-8 (`invalid_utf8`; the byte span is exactly the raw bad bytes, the scalar span the one replacement position).
- A leading U+FEFF byte-order mark is rejected (`bom_not_allowed`); U+FEFF
  anywhere else is `zero_width_character`.
- Control characters (U+0000–U+001F, U+007F) are rejected
  (`control_character`), except tab, which is a separator in ranges and
  rejected as whitespace in versions.
- Bidi controls (U+202A–U+202E, U+2066–U+2069) are rejected
  (`bidi_control_character`); zero-width characters (U+200B–U+200D) are
  rejected (`zero_width_character`). Full-width digits and other non-ASCII
  are not normalised: they fail the grammar at their exact position.
- Positions in certificates are **both** a UTF-8 byte offset and a Unicode
  scalar index, with spans in both units (a span never runs past the end
  of the input). Excerpts are bounded (at most 48 scalars: 16 of context,
  16 of span, 16 after) and escaped, however long the offending span is;
  rejection `message`/`expected` are at most 512 characters, however long
  the offending token is. The producer's own certificate always verifies.

## 3. Version grammar (SemVer 2.0.0, strict)

```
version    := core ["-" prerelease] ["+" build]
core       := major "." minor "." patch     ; numeric, no leading zeros
prerelease := identifier ("." identifier)*  ; [0-9A-Za-z-], non-empty,
                                            ; numeric identifiers: no leading zeros
build      := identifier ("." identifier)*  ; [0-9A-Za-z-], non-empty,
                                            ; leading zeros allowed
```

- No `v` prefix, no surrounding or inner whitespace, no partial versions
  (`1.2` is rejected, `missing_core_component`).
- Precedence follows SemVer 2.0.0 §11 exactly; build metadata is preserved
  in the certificate and ignored for precedence.
- Resource limits (named, tested): each core number and each numeric
  prerelease identifier is at most 15 digits (`number_too_large`); each
  identifier is at most 64 characters (`identifier_too_long`); at most 32
  prerelease and 32 build identifiers (`too_many_identifiers`).

## 4. Range dialect (one dialect, locked)

The dialect is the npm/node-semver range language, restricted and pinned
here. Anything not in this section is rejected loudly, never guessed.

```
range       := alternative ("||" alternative)*      ; OR, max 16 alternatives
alternative := comparator (separator comparator)*   ; AND, max 64 comparators
             | partial separator "-" separator partial   ; hyphen range,
               ; which must be the whole alternative, as in npm
separator   := (space | tab)+
comparator  := "*" | "x" | "X"
             | [op] partial
op          := "<" | "<=" | ">" | ">=" | "=" | "^" | "~"
partial     := major ["." minor ["." patch ["-" prerelease]]]
               ; each component numeric (no leading zeros) or x/X/*
```

Semantics (desugaring to primitive bounds; `-0` is the lowest prerelease,
so `<2.0.0-0` excludes `2.0.0-alpha` as well as `2.0.0`):

| Written        | Means                                  |
|----------------|----------------------------------------|
| `1.2.3`        | `=1.2.3`                               |
| `1.2` / `1.2.x`| `>=1.2.0 <1.3.0-0`                    |
| `1` / `1.x`    | `>=1.0.0 <2.0.0-0`                    |
| `*`            | `>=0.0.0` (prerelease gate still applies) |
| `<*` / `>*`    | `<0.0.0-0` (the empty range, as in npm) |
| `>=*`/`<=*`/`=*`| `>=0.0.0`                             |
| `>1.2.x`       | `>=1.3.0`                             |
| `>=1.2.x`      | `>=1.2.0`                             |
| `<1.2.x`       | `<1.2.0-0`                            |
| `<=1.2.x`      | `<1.3.0-0`                            |
| `^1.2.3`       | `>=1.2.3 <2.0.0-0`                    |
| `^0.2.3`       | `>=0.2.3 <0.3.0-0`                    |
| `^0.0.3`       | `>=0.0.3 <0.0.4-0`                    |
| `^1.2.x`       | `>=1.2.0 <2.0.0-0`                    |
| `^0.0.x`       | `>=0.0.0 <0.1.0-0`                    |
| `^0.x`         | `>=0.0.0 <1.0.0-0`                    |
| `~1.2.3`       | `>=1.2.3 <1.3.0-0`                    |
| `~1.2`         | `>=1.2.0 <1.3.0-0`                    |
| `~1`           | `>=1.0.0 <2.0.0-0`                    |
| `~0.2.3`       | `>=0.2.3 <0.3.0-0`                    |
| `1.2.3 - 2.3.4`| `>=1.2.3 <=2.3.4`                     |
| `1.2 - 2.3`    | `>=1.2.0 <2.4.0-0`                    |
| `1.2.3 - 2`    | `>=1.2.3 <3.0.0-0`                    |
| `* - 2.3.4`    | `>=0.0.0 <=2.3.4`                     |
| `1.2.3 - *`    | `>=1.2.3` (no upper bound)            |

Prerelease gate (npm rule, pinned): a version carrying a prerelease tag
satisfies an alternative only if at least one comparator **written in that
alternative** has the same `[major, minor, patch]` tuple and itself carries
a prerelease tag. So `*` does not match `1.0.0-alpha`, and
`>=1.2.3-alpha <2.0.0` does not match `1.5.0-alpha`.

Named deviations from npm (each is a tested edge case, not a bug):

- Empty range and empty alternative are rejected (`empty_alternative`);
  npm treats `""` as `*`. Loud beats silent in this lane.
- Build metadata in a range comparator is rejected (`build_in_range`);
  npm silently drops it.
- A `v` prefix is rejected everywhere (`expected_digit` / `invalid_comparator`).
- `^` and `~` require a numeric major (`wildcard_major_not_allowed` for `^*`).
- A wildcard followed by a number (`1.x.3`, `x.2.x`) is rejected
  (`wildcard_before_number`); npm silently reads `x.2.x` as `*`.
- A single `|` is rejected (`single_pipe`); commas are rejected
  (`invalid_character`). Only `||` separates alternatives.
- A `*` alternative does not swallow its siblings: npm collapses
  `* || 1.2.3-alpha` to `*`, silently losing the prerelease alternative
  (so npm rejects `1.2.3-alpha` there); here each alternative keeps its
  own prerelease gate, so it satisfies. Loud beats silent.
- An operator may be separated from its partial by spaces (`>= 1.2.3`),
  as in npm. A hyphen range requires spaces on both sides of `-`;
  `1.2.3-2.3.4` is one exact version with prerelease `2.3.4`. A hyphen
  range combined with other comparators is rejected
  (`hyphen_not_alone`), as in npm.

## 5. Range algebra verdict (three-valued, witnessed)

For each alternative the certificate states one of:

- `provably_empty` — with the two primitive bounds that contradict each
  other (strongest lower bound vs strongest upper bound) as the witness;
  or a strict bound below `0.0.0-0`, the minimum version; or a strict
  window `>X <successor(X)` (`1.0.0` → `1.0.1-0`, `1.0.0-alpha` →
  `1.0.0-alpha.0`), inside which no version exists.
- `provably_non_empty` — with a concrete witness version that satisfies
  the alternative, found by testing a bounded candidate set derived from
  the bounds. The witness must itself be a version inside the resource
  limits of section 3; if every witness would need a 16-digit component,
  the verdict is `unknown`, not a witness the grammar would reject.
  (Synthetic desugared bounds, e.g. the `<1000000000000000.0.0-0` above
  `^999999999999999.0.0`, may exceed the input limit by one digit.)
- `unknown` — no emptiness proof above and no candidate witness found.
  The program says so instead of claiming either way. Example:
  `>1.0.0 <1.0.1` (only prereleases lie between, and the gate excludes
  them; the bound-pair test alone cannot prove emptiness).

## 6. Certificate schema (v1)

Deterministic JSON (sorted keys, no timestamps). Every certificate carries
`cert_version: 1`, `kind`, `input_sha256` (of the raw input bytes; for
`satisfies`, of `version_bytes + b"\\n" + range_bytes`), and `verdict`.

- Accepted version: parsed components, canonical reconstruction, rules fired.
- Accepted range: alternatives → comparators (source text + span, structured
  partial, desugared primitive bounds), prerelease gate tuples, algebra verdict.
- Satisfies: both sub-certificates' claims plus a per-alternative,
  per-bound trace and the gate decision.
- Rejection: `rule_id`, human message, `expected`, position
  (byte offset + scalar index + spans), bounded escaped excerpt.

The verifier binds every structured claim back to the input: it re-reads
each comparator's source text at its claimed span with its own reader
(op, partial, prerelease, hyphen upper end, gate tuples must match what
was written), checks that comparator spans cover the whole range with
only separators inside an alternative and `||` between alternatives,
re-derives bounds/algebra/trace, and audits `unknown` with its own
candidate search. A certificate whose claims agree with each other but
not with the input — a rewritten partial, a dropped comparator, a
flipped trace — is invalid. Certificate JSON with duplicate keys is
rejected by the CLI before verification. The key set is exact at every level — top-level per kind/verdict, and
inside version claims, alternatives, comparators, spans, bounds,
algebra witnesses, trace entries, positions, and sub-certificates
(extra or missing fields are tampering). Claim types are strict JSON
types: `true` and `1.0` are not the integer `1`, and `1` is not a
boolean. Rejection `message`/`expected` are present and bounded
(≤512 chars). `verify` never raises on a malformed certificate —
including integers with thousands of digits, which are invalid, not
a crash.

## 7. Exit codes

`0` accepted / satisfies / certificate valid · `1` rejected / does not
satisfy / certificate invalid · `2` usage error. JSON mode (`--json`)
prints exactly one JSON object on stdout and nothing else, usage errors
included. Output is written as UTF-8 bytes regardless of the locale
encoding, so an ASCII terminal cannot turn a named rejection (or a
VALID certificate, or `--help`) into an encoding error. A closed stdout
(broken pipe) exits `1` with no traceback.
Command-line arguments are raw bytes: undecodable argv reaches the gate
exactly as typed, so hashes and byte positions describe the real input.
`--` ends
flag parsing, so flag-like input (`version -- --json`) reaches the gate.
`--stdin` streams: the whole stream is hashed and counted while only a
bounded prefix is kept, so an oversize certificate's `input_sha256` and
byte count describe the entire input, never a silent truncation.
`verify` reads at most 16 MiB of certificate JSON and reports exceeding
it as such; duplicate keys, non-JSON constants (`NaN`, `Infinity`), and
absurd nesting are an invalid certificate, not a crash.
