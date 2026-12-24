# OCTA reconcile vectors: the journal-only decision

Two cross-spec vectors for one evidence boundary. A gateway's own journal records a decision, but an independent witness log holds no matching record of the check behind it. What should a verifier report?

- **xq-1, journal-only decision → `lookup_not_verified`, never `none_attempted`.** A missing witness record is not evidence that the check was skipped. It is indistinguishable from the record being unavailable, so the journal's claim rests on the journal alone.
- **xq-2, the witness-backed twin → `lookup_verified`.** The positive control shows the limit is about missing evidence, not about such checks being unverifiable in principle.

This fills the gap noted on 15 December 2026: no vector here covered a report issued without any recorded lookup.

Origin: the AgentProto thread "Architecture Q1: authorization freshness and checkpoint responses across hops" (15–17 December 2026). The matched pair of histories is tested in [`agorail-labs/agentproto-freshness-demo`](https://github.com/agorail-labs/agentproto-freshness-demo), branch `q1-lookup-not-verified`.

## Status

**Proposed. Not a conformance claim, and not frozen.** The fixtures are synthetic, first-party data. They're shaped like a live OCTA gateway export and reproduce a case its nightly reconcile detects (there it is named `claimed_not_witnessed`). No production bytes are included, and the day (2026-01-07) is deliberately far from any live day.

One independent recomputation exists. Arjun Garg implemented his own adapter from the description and published a comparison against these exact bytes: [`q1-cross-suite/` at `ca56f45`](https://github.com/agorail-labs/agentproto-freshness-demo/tree/ca56f4574a4c61b156a90b1d696694ed2093f1f1/q1-cross-suite). It reproduces both findings and adds four controlled cases: binding mismatch, ambiguous witnesses, missing records and an invalid chain. The findings agree across the shared cases under its stated mapping, and no more than that is claimed.

## Files

| file | what |
|---|---|
| `journal-2026-01-07.jsonl` | synthetic gateway journal day: 2 decisions, `octa-chain.v2` |
| `witness-2026-01-07.jsonl` | synthetic witness day: a `REQUEST` record for decision 0 **only** |
| `reconcile-vectors/xq-1-journal-only-decision.json` | decision 1 → `lookup_not_verified`, never `none_attempted` |
| `reconcile-vectors/xq-2-witness-backed-decision.json` | decision 0 → `lookup_verified` (positive control) |
| `octa-reconcile-fixture.sha256` | integrity pins for the two fixture files (`sha256sum -c`) |
| `verify_reconcile.py` | stdlib checker: recomputes both chains, reconciles, checks the expected findings (exit 0 / 1 / 2) |
| `build_fixture.py` | deterministic generator of the two `.jsonl` files (stdlib, no randomness) |

The four files below and `verify_reconcile.py` are byte-identical to `examples/octa-reconcile-vectors/` in [MattyIceMatrix/vlc-1](https://github.com/MattyIceMatrix/vlc-1/tree/main/examples/octa-reconcile-vectors), the fixture commit Arjun's comparison pinned (`5766a2e`). `build_fixture.py` was changed here after the contribution: it names the encoding and the line ending when it writes, so a rebuild on Windows gives the same bytes.

| file | SHA-256 |
|---|---|
| journal | `49f79defd4032b4ffbb4c01be1858ae86f33ccb017828b5334110888f7e101a5` |
| witness | `e62b186cf250ab4561af61299b1524c978de3b4621953b54082f0bbbb3feece3` |
| xq-1 | `164620b12c0795b54c040fd44fa68715fd4d8b92fbcb8450b3744c5635ae928c` |
| xq-2 | `b95725d776ec52500b67c2135da4306471564fdbcbc13e952fa1f3beadbea4ef` |

## How to check

```
cd interop/octa-reconcile
sha256sum -c octa-reconcile-fixture.sha256
python3 verify_reconcile.py
```

Expected output: `lookup_verified` for decision 0, `lookup_not_verified` for decision 1, exit 0. To check reproducibility, run `build_fixture.py` in a scratch copy of this directory and compare the two `.jsonl` files byte for byte. It writes to its working directory.

## Divergences from AAE-native vectors (per CONTRIBUTING, cross-spec)

- **No JWS signing.** Integrity is by hash chain, recomputed from the bytes. In `octa-chain.v2`, the first record's `hash` is the SHA-256 of the record's canonical JSON without its `hash` member: sorted keys, `(",", ":")` separators, UTF-8. Every later record's `hash` is the SHA-256 of the previous hash's lowercase hex (UTF-8) concatenated with the record's canonical JSON without `hash`. `verify_reconcile.py` fails loud (exit 2) on any mismatch.
- **Not the composition-vector schema.** These are reconcile vectors (a journal joined to a witness log), not AAE envelopes paired with a counterpart proof. They live in `reconcile-vectors/`, not `vectors/`, so `tools/validate_interop_schema.py` (which reads `interop/*/vectors/`) and the PSEA checks are unaffected. If you'd prefer them under the AAE signed-JWS encoding, I'm glad to follow up once the mapping is agreed.
- **Vocabulary.** The finding names follow the AgentProto Q1 thread (16 December 2026). `none_attempted` is deliberately never produced.

## Reconcile rule

Join journal `class:"decision"` records to witness `class:"REQUEST"` records on `seq == decision_seq`. A match must also agree on `actor`, `verb`, `resource`, `allowed` and `args_sha256`. Matched → `lookup_verified`. Unmatched → `lookup_not_verified`; `none_attempted` is never inferred.

Contributed by Matthew Moore under Apache-2.0, matching this repository's LICENSE.
