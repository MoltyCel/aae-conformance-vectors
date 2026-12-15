# Fixtures

A fixture pins input bytes and the result the reference implementations give for them, with
its provenance in its own `manifest.json`. Vectors in `vectors/` are rebuilt and re-serialized
by their builders; a fixture keeps bytes that a rebuild would normalize away.

## Expectation table

| Fixture class | Cases | Checked by | Expected | Source, date |
|---|---|---|---|---|
| [`aae-psea-proof-exchange-v1/`](aae-psea-proof-exchange-v1/) | 1 | commands in its README | ACCEPT at step 7; action digest `d6583cbc…` bound to the signed envelope | vector `xp-1-aligned-principal`, see its `manifest.json` |
| [`integer-encoding-v1/`](integer-encoding-v1/) | 13 | `tools/check_integer_fixtures.py` | payload: P01, P04, P07, P08 accept; P02, P03, P05, P06 refuse (`payload_not_i_json`). enforce: E01, E04 PERMIT; E02, E03, E05 DENY | number canonicalization drift report, public-agentprotocol 2026Dec/0023, 2026-12-15; rule from aunatron/8thguard-open@fa82d22 |

Per-case expectations, digests included, are in each class's `expected.json`.
