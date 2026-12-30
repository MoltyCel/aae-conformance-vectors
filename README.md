# AAE Conformance Vectors v1.12.0

Test vectors for the Agent Authorization Envelope (AAE) Internet-Draft.

**Pinned draft revision:** [draft-kroehl-agentic-trust-aae-03](https://datatracker.ietf.org/doc/draft-kroehl-agentic-trust-aae/03/), published 2026-11-15

Every vector that tests the draft names this revision and the section it tests in
`section_ref`:

- native, `vectors/` (29, the delegation and revocation cases among them)
- composition, `interop/psea/vectors/` (6), together with draft-yossif-psea-02
- enforce, `vectors/enforce/` (26)
- resume, `vectors/resume/` (42): the resume schedules of arXiv:2610.31916v1
- ete, `vectors/ete/` (56): the Earn-then-Exploit scenes of arXiv:2611.00725v1

`python3 tools/check_section_refs.py` fails as soon as a vector cites another revision than
the one pinned above. CI runs it with the unit tests.

An AAE is a W3C Verifiable Credential, secured as an EdDSA JWS, that states what
an autonomous agent is authorized to do (MANDATE), the limits on those actions
(CONSTRAINTS), and the time bounds (VALIDITY). The draft specifies a nine-step
verification algorithm in Section 5. These vectors turn that algorithm from a
set of abstract MUST statements into an objective target: a fixed input AAE plus
the verifier result it has to produce.

## Purpose

An implementation claiming AAE conformance can validate against these vectors.
Each vector specifies an input AAE (a signed JWS in compact serialization) and
the expected verifier result, with a reference to the section of the draft that
governs the case.

Coverage of the 29 vectors:

| # | Vector | Result | Step | Mode | Draft section |
|---|--------|--------|------|------|---------------|
| 01 | Valid root AAE | ACCEPT | 7 | structural | §5 steps 1-7 |
| 02 | Expired (not_after) | REJECT | 3 | runtime | §2.4, §5 step 3 |
| 03 | Not yet valid (not_before) | REJECT | 3 | runtime | §2.4, §5 step 3 |
| 04 | Revocation endpoint 5xx | REJECT | 8 | runtime | §2.4, §5 step 8, §5.2 (deferred) |
| 05 | Single-use replay | REJECT | 5 | runtime | §2.4, §5 step 5 |
| 06 | Valid delegation, depth 2 | ACCEPT | 9 | structural | §3, §5 step 9 |
| 07 | Delegation grants action not in parent | REJECT | 9 | structural | §3, §5 step 9 |
| 08 | Delegation relaxes numeric constraint | REJECT | 9 | structural | §3, §5 step 9 |
| 09 | Delegation depth exceeds max_depth | REJECT | 9 | structural | §3, §5 step 9 |
| 10 | Delegation cycle (repeated id) | REJECT | 9 | structural | §5 step 9 |
| 11 | Delegation cascade revocation | REJECT | 9 | runtime | §7.5, §5 step 9 |
| 12 | Signing authority mismatch | REJECT | 1 | structural | §5 step 1 |
| 13 | Unrecognized required constraint | REJECT | 7 | structural | §2.3, §5 step 7 |
| 14 | Wrong cty protected header | REJECT | 2 | structural | §2.1, §5 step 2 |
| 15 | Currency mismatch in delegation | REJECT | 9 | structural | §3, §5 step 9 |
| 16 | Delegated AAE without ancestors | REJECT | 9 | structural | §3, §5 step 9 |
| 17 | Delegation chain without its root | REJECT | 9 | structural | §3, §5 step 9 |
| 18 | Two delegated AAEs naming each other as parent | REJECT | 9 | structural | §5 step 9 |
| 19 | Delegated AAE naming itself as parent | REJECT | 9 | structural | §5 step 9 |
| 20 | Delegation changes an unrecognized constraint | REJECT | 9 | structural | §3, §5 step 9 |
| 21 | Delegation relaxes a rate_limit | REJECT | 9 | structural | §3, §5 step 9 |
| 22 | Delegation downgrades a required constraint | REJECT | 9 | structural | §3, §5 step 9 |
| 23 | Unrecognized constraint changed on an intermediate link | REJECT | 9 | structural | §3, §5 step 9 |
| 24 | Delegated AAE without not_after | REJECT | 2 | structural | §2.4, §3, §5 step 2 |
| 25 | Ancestor AAE without not_after | REJECT | 9 | structural | §2.4, §5 steps 2 and 9 |
| 26 | Revoked AAE, single use not consumed | REJECT | 8 | runtime | §2.4, §5 step 8, §5.2 (deferred) |
| 27 | Grant forbids an action that `actions` lists | REJECT | 6 | structural | §2.2.1, §2.2.3, §5 step 6 |
| 28 | Delegated AAE drops its parent's grants | REJECT | 9 | structural | §3, §5 step 9 |
| 29 | Parent status cannot be determined | REJECT | 9 | runtime | §2.4, §5 step 9, §5.2 (deferred), §7.5 |

See [docs/CONFORMANCE.md](docs/CONFORMANCE.md) for the full vector-to-section
mapping and the rationale per case.

### Vectors that rest on the deferred revocation lookup

-03 §5.2 defers the lookup of a revocation status: a relying party that cannot perform it
rejects every AAE carrying `revocation_check` fail-closed at step 8. Eight vectors stop at
step 8 with a status supplied in their context: native 04 and 26, and resume R02 and R06 (P1
to P3 each). All of them expect REJECT, so a verifier that evaluates the supplied status and
one that rejects fail-closed under §5.2 give the same results. Native 29 stops at step 9,
because the undetermined status is the parent's; both verifiers reject there too. No vector
expects ACCEPT for an AAE carrying `revocation_check`; `tests/test_deferred_revocation.py`
checks this for the presented AAE.

The consequence of a revocation the relying party already knows is not deferred (§7.5);
vector 11 tests it.

### Coverage of three delegation cases

Three cases relate this set to the Accountable Agents Framework (AAF):

| Case | Vector | Expected |
|---|---|---|
| The parent grant is known to be revoked | `aae-vector-11` | REJECT at step 9 |
| The status of the parent cannot be determined | `aae-vector-29` | REJECT at step 9 |
| Valid chain, action within its scope | `aae-vector-06` | ACCEPT at step 9 |

`aae-vector-04` has an undetermined status too, but on the presented AAE, which has no parent.

## Usage

1. Clone the repo.
2. Run your verifier against each file in `vectors/`.
3. For each vector, compare your verifier's output against the `expected` field:
   `result` (ACCEPT or REJECT) and, for rejections, the `verification_step` at
   which the algorithm stops.
4. To claim conformance against draft-kroehl-agentic-trust-aae-03, all 29
   vectors must match. [What you may claim](docs/TESTING-YOUR-IMPLEMENTATION.md#7-what-you-may-claim)
   states the limits of that claim.

A reference verifier is provided in
[`examples/python-verify.py`](examples/python-verify.py). It implements the
Section 5 algorithm, performs real Ed25519 signature verification (resolving
DIDs from the fixtures under `testkeys/did-documents/`), and reports how many
vectors pass.

```
$ python3 examples/python-verify.py
PASS  01-valid-root-aae.json                     ACCEPT @ step 7
...
29/29 vectors passed
```

Requirements: Python 3.9+ and the `cryptography` package
(`pip install cryptography`). Schema validation additionally uses `jsonschema`.

## Testing your implementation

Two runners, one in Python (standard library only) and one in TypeScript (Node 20+), run
your own implementation against the native, enforce and resume vectors. You write a small
adapter that reads one JSON request on stdin and answers on stdout; the runner sends every
vector through it, prints PASS or FAIL with the mismatch, and exits 0 only if all pass.

    PYTHONPATH=runner/python python3 -m aae_conformance --impl "python3 my_adapter.py"

    cd runner/ts && npm ci && npm run build && cd ../..
    node runner/ts/dist/cli.js --impl "python3 my_adapter.py"

The guide, [docs/TESTING-YOUR-IMPLEMENTATION.md](docs/TESTING-YOUR-IMPLEMENTATION.md),
covers writing the adapter (skeletons in Python and JavaScript under
[`adapters/`](adapters/)), reading the result, recomputing an enforce verdict and its core
digest from the input, and which conformance claim a result supports. The wire format is
[docs/RUNNER-PROTOCOL.md](docs/RUNNER-PROTOCOL.md). CI runs both runners against
[`adapters/python-reference/`](adapters/python-reference/), the reference verifiers behind
the protocol, and requires 97/97 from each.

## Resume scenarios

[`scenarios/permission-to-retry/`](scenarios/permission-to-retry/) reads the 14 resume
schedules and three provider profiles of arXiv:2610.31916v1 against
the draft: one expected outcome per cell, or "not specified", with
the open questions listed in [`LUECKEN.md`](scenarios/permission-to-retry/LUECKEN.md).
[`vectors/resume/`](vectors/resume/) holds one vector per cell, 42 in all, built from those
two files by `tools/build_resume_vectors.py`: the presentation the draft decides for the cell
(first admission or repeat dispatch) and its result. 39 are native requests, the three R05
cells go through the enforce kernel. The history outcome (12 D, 30 not specified)
and the gaps each cell rests on are recorded in the vector's `cell` member; the runners do
not compare them, because the draft states no history outcome for a runner to check. To
recompute:

    PYTHONPATH=runner/python python3 -m aae_conformance \
      --impl "python3 adapters/python-reference/adapter.py" --family resume

prints `resume   42/42 passed`. CI rebuilds the directory and fails on any difference.

Both scenario readings, this one and [`scenarios/earn-then-exploit/`](scenarios/earn-then-exploit/),
were made against -02. The rules they rest on are unchanged in -03, so the vectors cite -03;
each scenario README lists the sections.

## Vector format

Each vector has eight fields: `id`, `name`, `description`, `section_ref`,
`verification_mode`, `input`, `expected`, and `rationale`. The format is defined
by [`schema/vector-schema.json`](schema/vector-schema.json).

### Three schemas, three vector families

A vector's shape follows the machine it exercises, so the set carries three schemas
rather than one widened one:

| Schema | Governs | Input | Answers |
|---|---|---|---|
| [`vector-schema.json`](schema/vector-schema.json) | the 29 native vectors in `vectors/` | one JWS plus context | ACCEPT / REJECT at a numbered §5 step |
| [`enforce-vector-schema.json`](schema/enforce-vector-schema.json) | `vectors/enforce/` | a mandate plus a transaction, or a record plus an authority proof | PERMIT / DENY / PENDING, or RATIFIED / REJECTED, with a recomputable core digest |
| [`interop-composition-vector-schema.json`](schema/interop-composition-vector-schema.json) | `interop/*/vectors/` | one AAE plus one artifact from another profile | eight staged rows |

Widening the native schema to admit the other two would mean dropping `secured_aae`
from `required` and turning `result` into a union enum — after which a native vector
missing its JWS, or claiming `PERMIT`, would still validate. Each schema keeps
`additionalProperties: false` and its own closed enums instead.

`section_ref` matches `draft-kroehl-agentic-trust-aae-[0-9]{2}` in all three. Which
revision it has to be is set by the pin at the top of this file and checked by
`tools/check_section_refs.py`.

### Enforce vectors

26 vectors under [`vectors/enforce/`](vectors/enforce/) cover the type form and
`action_binding` (10), the closed constraint language (8), the verdict vocabulary (3) and
ratification with its three guards (5). Each states its expected verdict **and the core
digest a conforming implementation has to reproduce from the input alone** — the digest is
the conformance target, since a verifier that returns the right verdict from the wrong core
has guessed the outcome rather than recomputed the decision.

    $ python3 examples/enforce-verify.py
    PASS  01-type-form-matches-permit.json               PERMIT
    ...
    26/26 enforce vectors passed

All 26 were also reproduced by a second, separately written implementation — the deployed
kernel behind `POST /enforce/check`. [`vectors/enforce/RESULTS.md`](vectors/enforce/RESULTS.md)
records that run vector by vector.

Because a domain tag is part of every digest, each vector states the tags it was built under
and the kernel version that wrote them. A kernel on different tags computes different digests
over identical input, so a vector that did not say which it assumed would be unfalsifiable.

The digests are computed against enforce kernel **3.0**, whose cores carry no free text:
`reason` is read from the result and never digested, on the verdict as on every predicate in
the trace. A core trace entry holds five fields — `predicate`, `field`, `value`, `bound`,
`result`. Two implementations have to agree on the decision, not on the wording that explains
it, and a vector that digested the wording would fail an implementation for a synonym.

The `input.context` object carries the facts a verifier needs but that a static
file cannot reproduce live: the current time (step 3), the requested action and
action attributes (steps 6-7), the subject-binding challenge-response outcome
(step 4), the set of already-consumed ids (step 5), revocation endpoint
responses keyed by AAE id (step 8), and the ordered ancestor chain for delegated
AAEs (step 9). DID resolution is offline against the documents in
`testkeys/did-documents/`.

## Verification mode

Each vector carries a required `verification_mode` of `structural` or `runtime`.
It records **how the expected verdict is reached**, closing an interop hazard
([#2](https://github.com/MoltyCel/aae-conformance-vectors/issues/2)): two
verifiers can return the same result on a vector for different reasons — one from
document structure, one from a runtime decision — and still diverge in
production.

- **structural** — the verdict is determined by document-only properties:
  signature, schema/`cty`, and the delegation checks that compare the presented
  AAE and its chain (actions subset, numeric/currency/allowlist monotonicity,
  depth, cycle). A verifier reaches the correct verdict from the documents alone.
- **runtime** — the verdict requires live external state the documents do not
  carry: the clock for the §2.4 validity window (`02`, `03`), a revocation lookup
  (`04` and `26`, and `11` and `29` for an ancestor), or single-use consumed-id tracking (`05`).

The line is sharp where it matters: `06` and `11` both stop at step 9, but `06`
is `structural` (chain shape) and `11` is `runtime` (ancestor revocation lookup).

**Disambiguation vs TechSpec v0.9 §17.** `verification_mode` is the *derivation*
axis — how a verifier computes the verdict. It is **orthogonal** to §17
enforcement, which is the *action* axis — whether a DENY verdict blocks (enforce)
or is logged (advisory). A `runtime` vector can be evaluated under an `advisory`
posture: you consult the clock/revocation to derive the verdict, then only log
it. The two never substitute for each other.

## Interoperability

An independent implementation (aeoess / APS) cross-encoded 6 overlapping delegation-verification
scenarios against the v1.1.0 `verification_mode` classification. The `runtime` / `structural`
labels match 6/6, and the cross-encoded vectors pass this repo's reference verifier.
Scope: a one-time cross-encoding (not a maintained set); alignment is at the label + verifier-verdict
level, not byte-identical vectors (APS encodes in its own canonical format).
Source: https://github.com/aeoess/aps-conformance-suite/tree/main/interop/aae-envelope/moltycel-format
Mapping: runtime = {02 expired-not-after, 11 cascade-revocation};
         structural = {06 valid-delegation, 07 action-superset, 08 constraint-relaxation, 15 currency-mismatch}.

### Receiver-side run: Correctover (v1.4.0)

Correctover (Guigui Wang) ran its own receiver-side verifier against the 15 native vectors
at `v1.4.0` (commit `531f880`). Provenance is `clean_room` by the receiver's own statement:
the verifier was written from the Section 5 algorithm of draft-kroehl-agentic-trust-aae-00
and this README's input format, without reading the reference verifier
([comment](https://github.com/a2aproject/A2A/issues/2391#issuecomment-7148988660)).

Result: 15/15 expected results matched, and every REJECT matched the expected step.

| Vector | Result | Step |
|---|---|---|
| 01 valid-root-aae | ACCEPT | – |
| 02 expired-not-after | REJECT | 3 |
| 03 too-early-not-before | REJECT | 3 |
| 04 revocation-endpoint-5xx | REJECT | 8 |
| 05 single-use-replay | REJECT | 5 |
| 06 delegation-valid-depth-2 | ACCEPT | – |
| 07 delegation-action-superset | REJECT | 9 |
| 08 delegation-constraint-relaxation | REJECT | 9 |
| 09 delegation-depth-exceeded | REJECT | 9 |
| 10 delegation-cycle-detection | REJECT | 9 |
| 11 delegation-cascade-revocation | REJECT | 9 |
| 12 signing-authority-mismatch | REJECT | 1 |
| 13 unrecognized-required-constraint | REJECT | 7 |
| 14 cty-header-wrong | REJECT | 2 |
| 15 currency-mismatch-delegation | REJECT | 9 |

Artifact: [DSHCorrectover/aae-conformance-crossrun@0f171ac, `run-v1.4.0-clean-room/`](https://github.com/DSHCorrectover/aae-conformance-crossrun/tree/0f171ac07181bff7169e6273d66020d221df1961/run-v1.4.0-clean-room)
(`per-case.json`, `input-digests.json`, `recount.json`, `environment.json`). The SHA-256
digests in `input-digests.json` match the 15 vector files at `531f880`, and a recount from
`per-case.json` against the vectors' `expected` blocks gives 15/15.

Two interpretation decisions the receiver reports, in its words:

1. "delegation chain traversal order: root → parent;"
2. "constraint evaluation happens at the AAE layer, before hand-off."

"Both were corrected during the run — first pass was 12/15; the three mismatches were exactly
these two decisions, and after fixing them 15/15 with no other changes."

Scope, quoted from the run's README: "It does **not** establish: conformance of any production
system; behavior of the challenge-response flow over a live transport (steps 4's challenge flag
is harness-supplied by the vectors); revocation over real HTTPS (the vectors supply canned
responses); correctness of the vectors themselves."

## External conformance suites

External implementers of related specifications can contribute vectors under
`interop/<spec-name>/`. See [CONTRIBUTING.md](CONTRIBUTING.md) for details.

Current suites:

- [`interop/psea/`](interop/psea/) — six composition vectors pairing an AAE
  with a draft-yossif-psea-02 proof over the same action, against the fixture
  published in [yuthent/psea-spec](https://github.com/yuthent/psea-spec)
  (`conformance/interop-aae/`, pinned at sha256 `f7d89f4d…d188`). They test a
  question neither profile answers alone: did the same human both mandate the
  action and approve it. Two join axes — the action digest (**confirmed**, 32
  octets recomputed identically on both sides) and the principal resolution
  (**confirmed** by the PSEA side at head `8bed788`; the mapping is supplied,
  not derived). All six vectors carry `"status": "confirmed"`, and the set is
  not a conformance claim. Governed
  by [`schema/interop-composition-vector-schema.json`](schema/interop-composition-vector-schema.json),
  which extends rather than replaces the native vector schema.

  Results are **eight staged rows**, not one composition verdict — `aae_native`,
  `action_linkage`, `principal_linkage`, `evidence_satisfaction`, `freshness`,
  `decision`, `admission`, `outcome`. The rows are framework-neutral: a coarser three-way
  result is a documented collapse of them, and a profile with its own stage
  vocabulary maps onto them. A single verdict column has to render a divergence
  and a missing binding with the same token; the rows keep them apart. Two of the
  six carry identical bytes and differ only in the relying party's enrollment
  state, so the rows also show a refusal turning into an authorization with the
  agent unchanged. A further vector has two AAE identifiers resolving to one
  principal, where a string comparison would report a mismatch.

- [`interop/octa-reconcile/`](interop/octa-reconcile/) — two proposed reconcile
  vectors (not frozen, not a conformance claim) for a report issued without any
  recorded lookup: a decision in a producer's hash-chained journal with no matching
  record in an independent witness log yields `lookup_not_verified`, never
  `none_attempted`; its witness-backed twin yields `lookup_verified`. Integrity is
  by hash chain (`octa-chain.v2`), not JWS, and the files sit in
  `reconcile-vectors/`, outside the composition schema. Synthetic fixtures, pinned by
  SHA-256 and recomputed independently in
  [agorail-labs/agentproto-freshness-demo](https://github.com/agorail-labs/agentproto-freshness-demo/tree/ca56f4574a4c61b156a90b1d696694ed2093f1f1/q1-cross-suite).

## Fixtures

[`fixtures/`](fixtures/) holds inputs whose bytes are the test, with the expected result of
the reference implementations and a provenance record per class. The expectation table is
[`fixtures/README.md`](fixtures/README.md).
[`integer-encoding-v1/`](fixtures/integer-encoding-v1/) writes one integer as different JSON
number tokens — `1000`, `1000.0`, `1e3`, the 2^53 boundary, `-0` — and records where a
runtime that parses every number into a double reaches a different result than the
reference: `1000.0` against a `range` grant is DENY for the enforce kernel and has the same
transaction digest as the PERMIT for `1000`.

    python3 tools/check_integer_fixtures.py

prints `13/13 integer-encoding fixtures passed`.

[`revocation-report-without-lookup-v1/`](fixtures/revocation-report-without-lookup-v1/)
runs the AAE of vector 04 against revocation status reports that carry no `http_status`, so
no lookup of the endpoint is recorded. The expected result for `{"revoked": false}` and `{}`
is REJECT at step 8 with `revocation_status_indeterminate`, as for a missing entry. The
reference verifier gives this result.

    python3 tools/check_revocation_fixtures.py           # 7/7 recorded results, 0 known deviations
    python3 tools/check_revocation_fixtures.py --strict  # 7/7 expected results

## Test keys

The keypairs under `testkeys/` are committed so that the signed vectors are
reproducible. **These keys are public and for testing only. Do not use them in
production.** `tools/genkeys.py` regenerates them and `tools/build_vectors.py`
rebuilds and re-signs every vector from the keys.

## Versioning

Vector set version: **1.12.0**.

Runner version: **1.1.0**, protocol `aae-conformance-runner/1`. The runners and their
protocol are versioned on their own: a runner release changes no vector, and a vector
release does not by itself change the protocol.

Since 1.11.0 all families cite one draft revision, the one pinned at the top of this file:

| Family | Count | Built against | Cites since 1.11.0 |
|---|---|---|---|
| native, `vectors/` | 29 | -00, vectors 27 to 29 -03 | -03 |
| composition, `interop/psea/vectors/` | 6 | -00 and draft-yossif-psea-02 | -03 and draft-yossif-psea-02 |
| enforce, `vectors/enforce/` | 26 | -02, enforce kernel 3.0 | -03, enforce kernel 3.0 |
| resume, `vectors/resume/` | 42 | -02 (39 native requests, 3 enforce kernel 3.0) | -03 |
| ete, `vectors/ete/` | 56 | -02, enforce kernel 3.0 | -03, enforce kernel 3.0 |

No input and no expected result changed with the move to -03. The enforce, ete and R05
vectors carry grants and no `actions`, a form that -02 did not allow and -03 §2.2.1 does.
-03 §10 names the enforce vectors at tag v1.4.0, commit
`531f880155ea1ce993a7ca74137b12c255d5b2ee`, as its normative reference; the enforce files
here differ from that commit in `section_ref` only. Fixtures, `interop/octa-reconcile/` and
the scenario documents keep the revision or source they were recorded against.

**Release history.** v1.1.0 added the required `verification_mode` field
(`runtime`|`structural`) to all 15 vectors and the schema (#2) — additive metadata, no
result changed. v1.2.0 added the AAE×PSEA cross-run composition suite. v1.3.0 adds the
enforce family: a third schema, 26 vectors against draft -02, and a reference verifier for
them. v1.4.0 recomputes all 26 enforce digests against enforce kernel 3.0, which no longer
digests `reason`. Same 26 vectors, same inputs, same verdicts and statuses — only the
expected core digests move, and `kernel_version` goes 2.0 → 3.0 with them. The v1.3.0 tag
stays as the pre-3.0 state. Unreleased: the reference verifier rejects malformed constraint
values, a delegation from a root AAE without `delegation_policy`, and a `delegator_aae_id`
that does not name the supplied parent, with two new step-9 codes
(`delegation_policy_missing`, `delegator_aae_id_mismatch`); `docs/CONFORMANCE.md` gains a
table of every rejection reason code the verifier emits. No vector and no expected result
changed.
Also unreleased until v1.6.0: the conformance runners 1.0.0 (Python and TypeScript), the
reference adapter, adapter skeletons, `tools/explain_enforce.py`, and the guide
`docs/TESTING-YOUR-IMPLEMENTATION.md`.
v1.6.0 adds the resume family: 42 vectors under `vectors/resume/` for the scenario matrix
in `scenarios/permission-to-retry/`, their builder, and runners 1.1.0 with
`--family resume`. It also releases everything listed as unreleased above. No existing
vector and no expected result changed. The number 1.5.0 is held for the grant-attenuation
vectors still in review (#14).
v1.7.0 fixes step 9 of the reference verifier: it now walks from the presented AAE over
`delegator_aae_id` to a root AAE, as -02 §5 step 9 states and the moltrust-api verifier
does. Before, it checked only the links between the ancestors that were supplied, so a
delegated AAE without its ancestors, without its root, in a two-envelope loop or naming
itself as parent was accepted. A missing parent now rejects with the new code
`delegation_ancestor_missing`, a repeated id with `delegation_cycle_detected`; supplied
envelopes off the path are ignored, and an ACCEPT carries the optional field
`root_issuer`. Four native vectors, 16 to 19, cover the cases. Vectors 01 to 15 and their
expected results are unchanged.
v1.8.0 adds the 56 scenes under `vectors/ete/`. v1.9.0 makes the reference verifier reject
an AAE without `not_before` or `not_after` and adds native vectors 24 and 25. v1.10.0 adds
native vector 26, the `reference` extra for the packages of the reference adapter, and the
fixture classes `integer-encoding-v1` and `revocation-report-without-lookup-v1`. No
existing vector and no expected result changed. v1.11.0 moves every `section_ref` to -03 and
adds `tools/check_section_refs.py`. No input and no expected result changed. v1.12.0 makes
the native reference verifier reject an AAE that carries grants, adds native vectors 27 to
29, and moves the three R03 resume vectors from ACCEPT at step 8 to ACCEPT at step 7.
Unreleased (#17): four native vectors, 20 to 23, for §3 rules the reference verifier did not
enforce at step 9. See [CHANGELOG.md](CHANGELOG.md).

*(This section read "1.1.0" until v1.3.0 while the v1.2.0 tag already existed. The line was
not bumped when the composition suite landed; it is correct from here on. The title carried
the same stale "1.1.0" until v1.4.0.)*

A change to a draft that alters a verifier outcome is a minor version bump, with the changed
vectors noted in the release.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for vector requirements, cross-spec
contributions, and the PR process.

## License

Apache 2.0. The vectors are free to use, modify, and redistribute. See
[LICENSE](LICENSE).

Copyright (c) 2026 CryptoKRI GmbH, Zurich (MolTrust).

## Spec

draft-kroehl-agentic-trust-aae-03,
https://datatracker.ietf.org/doc/draft-kroehl-agentic-trust-aae/03/

## Contact

lars@moltrust.ch
