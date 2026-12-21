# Changelog

Changes to the vector set and the reference verifiers. Releases before 1.7.0 are
described under "Release history" in [README.md](README.md#versioning).

## Unreleased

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
  to 23 are held for #17. The native family now has 21 vectors on main; all runner runs
  need 89/89.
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
  reference verifier accepts both; `expected.json` records that as a known deviation and
  `tools/check_revocation_fixtures.py --strict` reports it. The reference verifier and
  the existing vectors are unchanged.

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
