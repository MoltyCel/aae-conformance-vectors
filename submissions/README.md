# Submitted cases

A submitted case is one input for the reference verifiers of draft-kroehl-agentic-trust-aae-03, together with the outcome its submitter expects. Submitted cases are separate from the conformance vectors in `vectors/`. Turning a case into a vector is a review of its own.

## Submit a case

1. Fork the repository and create `submissions/<id>/case.json`. The id uses lowercase letters, digits and hyphens.
2. Check it locally if you like:

       pip install './runner/python[reference]' jsonschema
       python3 tools/submitted_case.py run submissions/<id>/case.json

3. Open a pull request and comment `/run-case` on it. A scheduled run also picks up cases without the comment, but GitHub can delay scheduled runs.

The workflow posts one comment per case with the full record. A changed file gets a new record, and earlier ones stay. A file that is not a valid case gets a comment with the reasons. The other checks on the pull request may wait for approval by a maintainer; the record does not depend on them.

## Format

The schema is [`schema/submitted-case-schema.json`](../schema/submitted-case-schema.json).

| Member | Content |
|---|---|
| `kind` | `enforce_check`: a mandate and a transaction. `native`: a signed AAE with its context. `ratify`: a prior record, a decision and an authority proof |
| `input` | as in the vectors of the same kind, see `vectors/enforce/` and `vectors/` |
| `expected` | `outcome`, `why` in one sentence, and `rule` if you expect a certain one |
| `source` | `author`, `created`, and for a case published elsewhere `uri`, `original_outcome` and `mapping` |
| `license` | Apache-2.0, MIT, BSD-3-Clause, CC0-1.0 or CC-BY-4.0 |

Outcomes are PERMIT, DENY and PENDING for `enforce_check`, ACCEPT and REJECT for `native`, and RATIFIED, REJECTED and CALLER_ERROR for `ratify`. A file may have up to 32 KiB, a pull request up to 10 cases.

In an `enforce_check` case each grant names its action by a digest. This prints it:

    python3 -c 'import hashlib, jcs; print("sha256:" + hashlib.sha256(b"aae:enforce-action:v1\x00" + jcs.canonicalize({"verb": "order", "item": "kettle"})).hexdigest())'

A `native` case is signed with a key from `testkeys/`, or with your own test key if the case carries the DID document in `did_documents`.

## Example

A customer approved one kettle for 49.00 EUR to 12 Elm Street, and the order now goes to another address.

```json
{
  "format": "aae-submitted-case/1",
  "id": "changed-address",
  "title": "The delivery address changes after the approval",
  "draft": "draft-kroehl-agentic-trust-aae-03",
  "kind": "enforce_check",
  "input": {
    "mandate": {
      "mandate_version": "1.0",
      "grants": [
        {
          "action_binding": "sha256:bc534d9c4d293595983c5d96e5b0044434ec98f8b362d7b387f3663a54184bd4",
          "type_fields": ["verb", "item"],
          "disposition": "allow",
          "constraints": [
            { "type": "exact", "field": "item_price", "value": "49.00 EUR" },
            { "type": "exact", "field": "delivery_address", "value": "12 Elm Street" }
          ]
        }
      ]
    },
    "transaction": {
      "action": { "verb": "order", "item": "kettle" },
      "item_price": "49.00 EUR",
      "delivery_address": "80 Harbour Road"
    }
  },
  "expected": {
    "outcome": "DENY",
    "rule": "exact",
    "why": "The address differs from the one in the mandate (section 2.2.3)."
  },
  "source": { "author": "Your name", "created": "2027-01-04" },
  "license": "Apache-2.0"
}
```

## Reading the record

The record follows the [Agent Conformance Reporting Format v0.1](https://lists.w3.org/Archives/Public/public-agent-conformance/2026Sep/0087.html), sections 1 and 5.5. The check is whether the reference authorizes the input, so `state` is `pass` for PERMIT, ACCEPT and RATIFIED and `fail` for the others.

- `comparison` states whether the outcome is the one you expected. A different outcome is recorded as it is.
- `fixture` is the control fixture record of section 5.5. It is `null` when you expect the input to be authorized, because that section covers controls that fail.
- `counts_as_control` is true when the reference refused the input under the rule you named.
- `not-exercised` with cause `out_of_scope` is the answer to a case with `"requires": ["execution_evidence"]`. The draft decides whether an action is authorized, and evidence about its execution is outside this repository.
- `inconclusive` means the reference verifier did not answer.
