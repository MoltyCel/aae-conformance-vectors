# Revocation status report without a recorded lookup, v1

An AAE with `validity.revocation_check` obliges the relying party to query the revocation
endpoint at step 8 and to reject when the status cannot be determined (-00 §2.4, §5 step 8).
The reference verifier reads the endpoint's answer from `context.revocation_responses`. In
these fixtures an entry that carries `http_status` records a lookup: the endpoint was asked
and answered with that status. An entry without `http_status` is a status report with no
recorded lookup.

`check_revocation` in `examples/python-verify.py` rejects a missing entry with
`revocation_status_indeterminate`. Until 2026-12-25 it read an entry without `http_status` as
an answer with status 200, so `{"revoked": false}` with no recorded lookup was accepted.
Vector 11 and `tests/test_python_verify.py` use an entry without `http_status` only with
`revoked: true`; no vector or test sent one reporting not revoked. The verifier now rejects
such an entry like a missing one, and `tests/test_revocation_lookup.py` covers it for the
presented AAE and for an ancestor.

## Provenance

| | |
|---|---|
| Source | this repository, `check_revocation` in [`examples/python-verify.py` lines 193-206 at `067dd98`](https://github.com/MoltyCel/aae-conformance-vectors/blob/067dd988ebe6fa5a5b49785d561dc537be3da195/examples/python-verify.py#L193-L206) |
| Found | 2026-12-15, while building the fixture classes in this directory |
| Built | 2026-12-21 against `d39776f`; `examples/python-verify.py` is the same at both commits |
| Rebuilt | 2026-12-25 with the fixed verifier; only the observed results of R01 and R02 changed |
| Inputs | the secured AAE and context of `vectors/04-revocation-endpoint-5xx.json`; only `revocation_responses` is replaced |

Nothing is copied from outside this repository. [`interop/octa-reconcile/`](../../interop/octa-reconcile/)
covers a report without a recorded lookup for a hash-chained journal checked against a
witness log; it does not run step 8 of the AAE verifier.

## Files

| File | What it is |
|---|---|
| `aae.jws` | the secured AAE of vector 04, without a trailing newline |
| `cases/R01.json` … `R03.json` | context with a status report and no recorded lookup |
| `cases/C01.json` … `C04.json` | controls: no entry, and three recorded lookups |
| `expected.json` | per case the expected result, the result the reference verifier gave at build time (`observed`) and `known_deviation` |
| `manifest.json` | SHA-256 of every file above, provenance, the known deviations |

## Expected results

A report with no recorded lookup that would let the AAE pass gets the result of a missing
entry: the relying party has no evidence that it queried the endpoint. A report of revoked
is rejected as revoked, as vector 11 expects for an ancestor.

| Case | `revocation_responses` entry | Expected | Reference verifier at `d39776f`, before the fix |
|---|---|---|---|
| R01 | `{"revoked": false}` | REJECT @ 8 `revocation_status_indeterminate` | ACCEPT @ 8, known deviation |
| R02 | `{}` | REJECT @ 8 `revocation_status_indeterminate` | ACCEPT @ 8, known deviation |
| R03 | `{"revoked": true}` | REJECT @ 8 `revoked` | same |
| C01 | no entry | REJECT @ 8 `revocation_status_indeterminate` | same |
| C02 | `{"http_status": 200, "revoked": false}` | ACCEPT @ 8 | same |
| C03 | `{"http_status": 200, "revoked": true}` | REJECT @ 8 `revoked` | same |
| C04 | `{"http_status": 503}` | REJECT @ 8 `revocation_status_indeterminate` | same, the context of vector 04 |

Since the fix the reference verifier gives the expected result for all seven cases.

## Running

    pip install cryptography
    python3 tools/check_revocation_fixtures.py

checks every case against the result recorded in `observed` and prints
`7/7 revocation-report fixtures give their recorded result, 0 of them a known deviation
from the expected result`, exit status 0. When the verifier changes, the run fails and
`expected.json` has to be rebuilt with `--write`.

    python3 tools/check_revocation_fixtures.py --strict

compares against `expected` only and prints
`7/7 revocation-report fixtures give the expected result`, exit status 0. A case that
deviates is marked `DEVIATES` and gives exit status 1. CI runs both forms.

`--write` rebuilds every file except this README. A rebuild on the committed state leaves
`git status` clean.

## Scope

The runners in `runner/` do not send these cases, and no schema in `schema/` governs them.
The expected results are author-produced and have not been rerun by another party.
