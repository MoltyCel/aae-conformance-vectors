# Changelog

Changes to the vector set and the reference verifiers. Releases before 1.7.0 are
described under "Release history" in [README.md](README.md#versioning).

## Unreleased

### Fixed

- Reference verifier, step 9 (`examples/python-verify.py`, `check_link`): three §3
  rules were not enforced on a delegation link, so a chain that broke one of them was
  accepted (#17).
  - A constraint type the verifier does not recognize, present in parent and child with
    different values, now rejects with the new code
    `delegated_unrecognized_constraint_differs`. The verifier cannot determine that the
    child is equal to or more restrictive. The `required` member is compared by the
    §3 required rule, not as part of the value, so a change from `required: false`
    to `required: true` passes this check. Values are compared by JSON type, so `true`
    and `1` differ. The check runs on every link of the chain.
  - A delegated `rate_limit` above the parent's value now rejects with
    `delegated_constraint_relaxed`. One whose `window` differs from the parent's rejects
    with the new code `delegation_rate_limit_window_mismatch`. A `rate_limit` or
    `max_transaction_value` whose value is not a finite number in parent or child, such
    as `true`, `NaN` or a string, rejects with `constraint_unevaluable`, because it
    cannot be compared.
  - A required parent constraint that the child keeps but marks `required: false` now
    rejects with `required_parent_constraint_dropped`, as an omitted one already did.

### Added

- Native vectors 20 to 23: `20-delegation-unrecognized-differs`,
  `21-delegation-rate-limit-relaxation`, `22-delegation-required-downgraded`,
  `23-delegation-unrecognized-differs-intermediate`. All four are REJECT at step 9,
  `structural`, and cite -03. The native family now has 29 vectors; all runner
  runs need 97/97.

### Changed

- Vectors 01 to 19 and 24 to 29, and their expected results, are unchanged.

## 1.12.0

### Fixed

- The native reference verifier `examples/python-verify.py` ignored grants: it accepted an AAE
  whose grant forbids the requested action as long as `mandate.actions` lists it, and a chain
  whose child had dropped its parent's grants. It does not evaluate grants, and -03 §2.2.1
  requires such a relying party to reject. It now rejects a presented AAE with a `grants`
  member at step 6 and a chain with grants in an ancestor at step 9, both with the new code
  `grants_not_evaluated`. An implementation modelled on the earlier version should make the
  same change.
- `docs/CONFORMANCE.md`, table for the moltrust-api evaluator: step 4 described the state
  before the challenge-response at `submit`, and step 1 listed signing-authority case (b) as
  open although it is rejected, as -03 requires. Both rows, the summary and the follow-up list
  now state what the two routes do.

### Changed

- The three R03 resume vectors carry no `revocation_check` and expect ACCEPT at step 7,
  before at step 8. -03 §7.5 has a conforming implementation reject an AAE carrying that
  member while the lookup is deferred, so the former vectors failed such a verifier
  (resume 39/42). The row tests a policy change after issuance and does not depend on the
  member. The signed AAE, the context, `expected.verification_step`, `section_ref` and
  `rationale` change in these three files. ACCEPT after a recorded lookup stays covered by
  case C02 of `fixtures/revocation-report-without-lookup-v1`.

### Added

- Native vector 27, `27-grant-forbids-listed-action` (REJECT at step 6, `structural`), and 28,
  `28-delegation-drops-parent-grants` (REJECT at step 9, `structural`). A verifier that
  evaluates grants and one that does not give the same result on both.
- Native vector 29, `29-delegation-parent-status-unknown` (REJECT at step 9, `runtime`): the
  endpoint for the parent's status answers HTTP 503. A verifier that rejects a parent known to
  be revoked and lets an undetermined status pass had passed the whole set; the runner tests
  now run it (mode `ancestor-unknown-passes` of `runner/test-adapters/faulty.py`). The native
  family has 25 vectors, all runner runs need 93/93. Numbers 20 to 23 stay held for #17.
- `tests/test_deferred_revocation.py` runs a verifier that rejects every AAE carrying
  `revocation_check` against all native requests and fails when one of them expects more.

## 1.11.0

### Changed

- Every `section_ref` that cites the draft names draft-kroehl-agentic-trust-aae-03, published
  2026-11-15, with the section number valid there. Before, the native and composition
  vectors cited -00 and the enforce, resume and ete vectors -02. The enforce vectors, the ete
  vectors and R05 now name a section as well. No input, no expected result and no core digest changed.
- Native vector 11 cites §7.5 (Delegation Revocation), which was §6.5 in -00. Its rationale
  quotes the -03 rule: a relying party that has determined that a parent is revoked MUST treat
  the descendants as invalid.
- Native vector 04 is marked as a vector for a deferred capability. -03 §5.2 defers the
  revocation lookup, and a relying party that cannot perform it rejects at the same step, so
  the expected REJECT at step 8 stays. The decision and its reason are in the vector's
  `rationale`. Vector 26 and the resume vectors R02, R03 and R06 say what the deferral means
  for them.
- The rationale of vector 25 quotes step 9 of -03, which performs steps 1 and 2 over every
  ancestor.
- The reserved-names guard treats -03 as published.

### Added

- README: the pinned draft revision with its publication date, a table of the vectors that
  rest on the deferred lookup, and the coverage of three delegation cases. One case has no
  vector: a parent whose status cannot be determined.
- `tools/check_section_refs.py` fails when a `section_ref` names another revision than the
  README pins, or a section that revision does not have. `tests/test_check_section_refs.py`
  runs it in CI.

### Known limits

- The native reference verifier does not evaluate grants and does not reject an AAE carrying
  them, which -03 §2.2.1 requires. No native vector carries grants.
- A verifier that rejects every AAE carrying `revocation_check` under §5.2 answers the three
  R03 resume vectors with REJECT at step 8, where they expect ACCEPT.

## 1.10.0

### Fixed

- On Windows `tools/build_ete_vectors.py`, `tools/check_integer_fixtures.py` and
  `tools/check_revocation_fixtures.py` wrote with the platform defaults, CRLF and in the two
  fixture tools cp1252. A rebuild gave 118 files under `vectors/ete/`, `scenarios/` and
  `fixtures/` other bytes than the committed ones. They now write UTF-8 and LF, and so does
  `tools/genkeys.py`. `tests/test_writers_pin_bytes.py` fails in CI when a tool writes text
  without naming both. No vector and no expected result changed. Found while checking the
  report by Xinghua Zhao (SynomosAI), whose #36 fixes the same defect in the four vector
  builders (#41).
- The packages of the reference adapter were not declared. In a fresh clone without `jcs`,
  the documented command failed on the three R05 vectors (resume 39/42) and on every
  enforce vector (60/89 over all families), with a `ModuleNotFoundError` that read like a
  vector defect. `runner/python/pyproject.toml` now has the extra `reference`
  (`cryptography`, `jcs==0.3.0`). The guide gives `pip install cryptography jcs==0.3.0`,
  and the adapter answers a missing package with one line that names it and this command.
  The runner itself still needs no packages.
- On Windows the four vector builders wrote with the platform defaults: CRLF line endings,
  and cp1252 in the enforce and the composition builder. A rebuild listed 101 files under
  `vectors/` and `interop/` as changed. All four builders now set `newline="\n"`, and the
  two that named no encoding for non-ASCII output set `encoding="utf-8"`. With
  `core.autocrlf=false` a rebuild on Windows leaves both directories unchanged (#36).
- `npm test` in `runner/ts` failed on Windows (7 passed, 13 failed) because the tests
  passed unquoted paths to `--impl`, which is split by POSIX rules. The tests now quote
  them (#37). The runner is unchanged.

### Added

- Native vector 26, `26-revoked-single-use-unconsumed` (REJECT at step 8, `runtime`): the
  id is not consumed, the endpoint answers 200 with `revoked: true`, and revocation alone
  decides. The report showed that R07 and R08 both stop at step 5, so a verifier that never
  reads `revocation_responses` passes the pair. In the resume family R02 and R06 already
  cover revocation without consumption; that verifier fails there. The native family did
  not cover it: a verifier that queries the status and ignores `revoked: true` on the
  presented AAE passed 21/21, and now gets 21/22. The runner tests run that verifier (mode
  `leaf-ignores-revoked` of `runner/test-adapters/faulty.py`). The native family now has 22
  vectors; all runner runs need 90/90. Numbers 20 to 23 stay held for #17.
- Fixture class `fixtures/integer-encoding-v1/`: 13 cases, one integer written as
  different JSON number tokens (zero fraction, exponent, the 2^53 boundary, negative
  zero, digits as a string). Eight go through the I-JSON gate in front of the composition
  action digest, five through the enforce range predicate. Expected results come from the
  reference implementations; `tools/check_integer_fixtures.py` checks them.
  The runners do not send these cases. Provenance in the fixture's `manifest.json`. No
  existing vector and no expected result changed.
- Fixture class `fixtures/revocation-report-without-lookup-v1/`: 7 cases on the AAE of
  vector 04. Three send a revocation status report without `http_status`, so no lookup of
  the endpoint is recorded; four are controls. Expected for `{"revoked": false}` and `{}`:
  REJECT at step 8, `revocation_status_indeterminate`, as for a missing entry. The
  reference verifier accepted both until #45, see "Changed". CI runs
  `tools/check_revocation_fixtures.py --strict`, which compares against the expected
  results only. The existing vectors are unchanged.
- `interop/octa-reconcile/`: two proposed cross-spec vectors, for a decision in a gateway
  journal with and without a matching witness record.

### Changed

- CI installs the `reference` extra in place of a separate package list.
- `examples/python-verify.py` read a revocation entry without `http_status` as an answer
  with status 200, so `{"revoked": false}` and `{}` passed step 8 with no lookup recorded.
  Such an entry now rejects with `revocation_status_indeterminate`, like a missing one, for
  the presented AAE and for ancestors. `revoked: true` without `http_status` still rejects
  as revoked, as vector 11 expects (#45).
- Vectors 01 to 19, 24 and 25, the enforce and resume vectors, and their expected results
  are unchanged.

### Credit

The missing `jcs` declaration and the R07 / R08 pair were reported by Xinghua Zhao
(SynomosAI) on
[public-agentprotocol](https://lists.w3.org/Archives/Public/public-agentprotocol/2026Dec/0041.html).
Xinghua Zhao also reported both Windows defects and fixed them in #36 and #37.

## 1.9.0

### Fixed

- Reference verifier, step 2 (`examples/python-verify.py`, `check_schema`): an AAE whose
  `validity` block had no `not_after`, or no `not_before`, was accepted. Both members are
  REQUIRED by §2.4 in -00 and -02, and §5 step 2 rejects an AAE whose required member is
  absent or has the wrong JSON type. A delegated AAE without `not_after` was accepted at
  step 9; the parent's window still bounded it, because each ancestor's `not_after` is
  checked at step 9, so the gap was one of conformance. The verifier now rejects such an
  AAE at step 2 with the new code `missing_validity_bounds`, and an ancestor without
  either member at step 9 with the same code (-00 §5 step 9: the payload-and-schema
  check applies to each ancestor). A value that is not a string, or not a date-time with a UTC offset, is
  rejected the same way.

### Added

- Native vectors 24 and 25: `24-delegation-no-not-after` (REJECT at step 2) and
  `25-delegation-ancestor-no-not-after` (REJECT at step 9), both `structural`. Numbers 20
  to 23 are held for #17. The native family now has 21 vectors; all runner runs
  need 89/89.

### Changed

- Runner tests: the generic-error test now selects enforce vectors 24 and 25 with
  `--family enforce`, since `--vector 24-` also matches native vector 24.
- Vectors 01 to 19 and their expected results are unchanged.

## 1.7.0

### Fixed

- Reference verifier, step 9 (`examples/python-verify.py`): a delegated AAE was accepted
  when its chain did not end at a root AAE. The verifier checked only the links between
  the ancestors that were supplied in `delegation_chain`; it did not require each
  `delegator_aae_id` to name a supplied AAE, nor the last ancestor to be a root. A
  delegated AAE presented without ancestors, a chain with its root left out, two delegated
  AAEs naming each other as parent, and a delegated AAE naming itself as parent were all
  accepted at step 9. Step 9 now walks from the presented AAE over `delegator_aae_id` to
  the first AAE without `mandate.delegation`, as -02 §5 step 9 states and as the
  moltrust-api verifier already does. The production verifier was not affected.
  - A parent that no supplied AAE carries rejects at step 9 with the new reason code
    `delegation_ancestor_missing`.
  - An id that appears a second time on the path, or a parent id carried by more than one
    supplied AAE, rejects at step 9 with `delegation_cycle_detected`.
  - Supplied AAEs that are not on the path are ignored, whatever their content and order.

### Added

- Native vectors 16 to 19 for the four cases above:
  `16-delegation-no-ancestors`, `17-delegation-root-omitted`,
  `18-delegation-mutual-parents`, `19-delegation-self-parent`. All four are REJECT at
  step 9 and `structural`. The native family now has 19 vectors; all runs need 87/87.
- Optional field `root_issuer` on every ACCEPT of the reference verifier: the `issuer` of
  the root AAE that ends the verified chain (for a non-delegated AAE, its own issuer).
  `result`, `verification_step` and `rejection_reason` are unchanged, and conformance is
  still compared on `result` and `verification_step` only.

### Changed

- `docs/CONFORMANCE.md`: the step-9 row of the moltrust-api production status now
  reflects the chain walk in `app/enforcement/delegation_chain.py`; it read "Gap".
- Vectors 01 to 15 and their expected results are unchanged.

### Credit

Reported by Kai Karlstrom, Kirkaldy.
