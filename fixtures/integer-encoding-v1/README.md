# Integer encoding across runtimes, v1

Thirteen inputs that each carry one integer, written as a different JSON number token.
Python's `json` module keeps `1000` as an int and reads `1000.0` and `1e3` as floats.
JavaScript's `JSON.parse` turns all three into the same IEEE 754 double, and reads
`9007199254740993` as `9007199254740992`. RFC 8785 serializes the value after parsing, so
both runtimes compute the same digest over these inputs. They can still disagree on whether
the value is an integer, and that decides the result.

## Provenance

| | |
|---|---|
| Source | Report of number canonicalization drift between a Python signer and a JavaScript verifier, public-agentprotocol, [2026Dec/0023](https://lists.w3.org/Archives/Public/public-agentprotocol/2026Dec/0023.html), 2026-12-15 |
| Rule read from | [aunatron/8thguard-open@fa82d22](https://github.com/aunatron/8thguard-open/blob/fa82d2251ae28624a3ee7938d963d2e393de529e/packages/receipt-verifier/index.mjs#L7), `packages/receipt-verifier/index.mjs` line 7, commit of 2026-12-01, Apache-2.0, read on 2026-12-15 |
| Built | 2026-12-15 against `067dd98` of this repository |

Nothing is copied from either source. The rule there admits a number only if it is a safe
integer (absolute value at most 2^53 - 1) and not negative zero. The tokens, inputs and
expected results here are built from the reference implementations of this repository.

## Files

| File | What it is |
|---|---|
| `payload/P01.json` … `P08.json` | `{"amount_minor":<token>,"currency":"CHF"}`, one token per file |
| `enforce/E01.json` … `E05.json` | the transaction of enforce vector 15 with `<token>` as `amount` |
| `enforce/mandate.json` | the mandate of enforce vector 15: one grant, `range` on `amount`, lo 0, hi 1000 |
| `expected.json` | the token and the expected result per case |
| `manifest.json` | SHA-256 of every file above, provenance, the commit the set was built on |

The input files end without a newline and hold the token exactly as listed. Their bytes are
the test: an editor that reformats `1000.0` to `1000` removes the case. Check with
`shasum -a 256` against `manifest.json` after any edit.

## Expected results

Payload group, through the I-JSON gate in front of the composition action digest
(`examples/composition-verify.py`, `recompute_action_digest`). A refusal is what the
composition checker reports as `action_linkage INDETERMINATE` / `payload_not_i_json`.

| Case | Token | Result | Detail |
|---|---|---|---|
| P01 | `250000` | accept | digest `efcd726f…` |
| P02 | `250000.0` | refuse | non-integer number |
| P03 | `2.5e5` | refuse | non-integer number |
| P04 | `9007199254740991` | accept | largest safe integer |
| P05 | `9007199254740992` | refuse | outside the safe integer range |
| P06 | `9007199254740993` | refuse | outside the safe integer range |
| P07 | `-0` | accept | canonical form `0`, digest `10cf5828…` |
| P08 | `"250000"` | accept | a string, digest `1b6a7ec0…`, distinct from P01 |

Enforce group, through `enforce_check` of enforce kernel 3.0 (`examples/enforce-verify.py`).

| Case | Token | Verdict | Range predicate |
|---|---|---|---|
| E01 | `1000` | PERMIT | PASS; core digest equals that of enforce vector 15 |
| E02 | `1000.0` | DENY | FAIL, transaction value is not a bounded integer |
| E03 | `1e3` | DENY | FAIL, transaction value is not a bounded integer |
| E04 | `-0` | PERMIT | PASS |
| E05 | `9007199254740993` | DENY | FAIL, transaction value is not a bounded integer |

E01, E02 and E03 share one transaction digest (`db2d7683…`) and differ in verdict. An
implementation that decides on the parsed double gives PERMIT for all three; to reproduce
E02 and E03 it has to see the token, as the schema check of the composition suite does with
a Decimal hook (`tools/validate_interop_schema.py`). P02 and P03 show the same split at the
composition gate: a refusal for the reference, a digest equal to P01 for a parser that has
already dropped the fraction.

P07 and E04 are accepted here as zero. The rule in the source refuses negative zero. The
reference implementations of this repository do not see the sign, because Python's `json`
reads `-0` as the int `0`, and RFC 8785 writes negative zero as `0` in either runtime.

E05 has no core digest and no transaction digest. The canonicalizer (`jcs` 0.3.0) refuses
2^53 + 1, and `examples/enforce-verify.py` records a refused canonicalization as `null`.
`jcs` 0.2.1 and JSON.parse instead round the value silently to 2^53 and yield a digest. The
verdict is DENY in both cases. P06 refuses the same number at the I-JSON gate.

## Running

    pip install cryptography jcs==0.3.0
    python3 tools/check_integer_fixtures.py

prints one line per case and `13/13 integer-encoding fixtures passed`, exit status 0.
`--write` rebuilds every file in this directory from the reference implementations. A
rebuild on the committed state leaves `git status` clean; a difference means the committed
files no longer match the reference implementations.

## Scope

The runners in `runner/` do not send these cases, and no schema in `schema/` governs them.
The expected results are the reference implementations' results on this repository's
commit. They are author-produced and have not been rerun by another party.
