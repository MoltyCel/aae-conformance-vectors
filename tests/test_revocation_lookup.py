"""A revocation entry accepts only as a recorded 200 with revoked: false (steps 8, 9).

An AAE with validity.revocation_check obliges the relying party to query the
endpoint and to reject when the status cannot be determined (-00 §2.4, §5
step 8). An entry in context.revocation_responses records such a query by its
http_status. Without one, the status is indeterminate unless the entry reports
revoked: true, which vector 11 rejects as revoked.

The answer has to carry "a boolean revoked member" (-03 §2.4). An answer without one, or
with a status other than 200, leaves the revocation status undetermined and rejects.
test_only_a_boolean_revoked_accepts states that as an invariant over every combination of
status and value below.

Run from the repository root:

    pip install cryptography pytest
    python3 -m pytest tests/test_revocation_lookup.py
"""
from __future__ import annotations

import importlib.util
import os

import pytest

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))


def _load(name: str, relpath: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, relpath))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verifier = _load("python_verify", "examples/python-verify.py")
bv = _load("build_vectors", "tools/build_vectors.py")

ROOT_ID = "urn:uuid:7e570000-0000-4000-8000-0000000000a0"
CHILD_ID = "urn:uuid:7e570000-0000-4000-8000-0000000000b1"

INDETERMINATE = "revocation_status_indeterminate"

# (entry, rejection reason on the presented AAE, or None for ACCEPT)
ENTRIES = {
    "no-status-not-revoked": ({"revoked": False}, INDETERMINATE),
    "no-status-empty": ({}, INDETERMINATE),
    "status-null": ({"http_status": None, "revoked": False}, INDETERMINATE),
    "status-string": ({"http_status": "200", "revoked": False}, INDETERMINATE),
    "status-boolean": ({"http_status": True, "revoked": False}, INDETERMINATE),
    "no-status-revoked-string": ({"revoked": "true"}, INDETERMINATE),
    "no-status-revoked": ({"revoked": True}, "revoked"),
    "status-200-not-revoked": ({"http_status": 200, "revoked": False}, None),
    "status-200-revoked": ({"http_status": 200, "revoked": True}, "revoked"),
    "status-503": ({"http_status": 503}, INDETERMINATE),
    "status-200-no-revoked": ({"http_status": 200}, INDETERMINATE),
    "status-200-revoked-string": ({"http_status": 200, "revoked": "unknown"}, INDETERMINATE),
    "status-200-revoked-null": ({"http_status": 200, "revoked": None}, INDETERMINATE),
    "status-200-unparseable": ({"http_status": 200, "unparseable": True}, INDETERMINATE),
    "status-404": ({"http_status": 404}, INDETERMINATE),
    "status-404-not-revoked": ({"http_status": 404, "revoked": False}, INDETERMINATE),
    "entry-not-an-object": ("not revoked", INDETERMINATE),
}

ABSENT = object()
STATUSES = [ABSENT, None, True, "200", 200.0, 0, 199, 200, 201, 204, 301, 304, 400, 401, 403,
            404, 410, 429, 499, 500, 503]
REVOKED_VALUES = [ABSENT, None, True, False, 0, 1, 0.0, "", "false", "true", "unknown", [], {},
                  [False], {"revoked": False}]


def _validity() -> dict:
    return {"not_before": bv.NB, "not_after": bv.NA, "single_use": False,
            "revocation_check": "https://aae.example/status"}


def _context(aae_id: str, entry: dict, **extra) -> dict:
    return dict({
        "current_time": bv.NOON,
        "requested_action": "read",
        "action_context": {"amount": 50, "currency": "USD"},
        "subject_binding": {"challenge_response_valid": True},
        "revocation_responses": {aae_id: entry},
    }, **extra)


def _verdict(got: dict) -> tuple:
    return got["result"], got["verification_step"], got["rejection_reason"]


def _verify_presented(entry) -> dict:
    jws = bv.sign_jws(bv.vc(ROOT_ID, bv.REGISTRY, bv.AGENT_001, {
        "mandate": bv.root_mandate(["read"]),
        "constraints": {"max_transaction_value": bv.max_tx(500, "USD")},
        "validity": _validity(),
    }), bv.REGISTRY_KEY)
    return verifier.verify(jws, _context(ROOT_ID, entry))


def _verify_ancestor(entry) -> dict:
    root = bv.sign_jws(bv.vc(ROOT_ID, bv.REGISTRY, bv.AGENT_A, {
        "mandate": bv.root_mandate(["read"], delegation_policy={"max_depth": 2}),
        "constraints": {"max_transaction_value": bv.max_tx(500, "USD")},
        "validity": _validity(),
    }), bv.REGISTRY_KEY)
    child = bv.sign_jws(bv.vc(CHILD_ID, bv.AGENT_A, bv.AGENT_B, {
        "mandate": {"actions": ["read"], "delegation": {
            "delegator_did": bv.AGENT_A, "delegator_aae_id": ROOT_ID,
            "delegator_aae_uri": "https://aae.example/p/" + ROOT_ID,
            "depth": 1, "max_depth": 2}},
        "constraints": {"max_transaction_value": bv.max_tx(300, "USD")},
        "validity": {"not_before": bv.NB, "not_after": bv.NA, "single_use": False},
    }), bv.AGENT_A_KEY)
    return verifier.verify(child, _context(ROOT_ID, entry, delegation_chain=[root]))


@pytest.mark.parametrize("name", sorted(ENTRIES))
def test_presented_aae(name):
    entry, reason = ENTRIES[name]
    got = _verify_presented(entry)
    assert _verdict(got) == ("REJECT" if reason else "ACCEPT", 8, reason)


@pytest.mark.parametrize("name", sorted(ENTRIES))
def test_ancestor(name):
    """Step 9 applies the revocation check to every ancestor with the same rule."""
    entry, reason = ENTRIES[name]
    got = _verify_ancestor(entry)
    expected = "ancestor_revoked" if reason == "revoked" else reason
    assert _verdict(got) == ("REJECT" if reason else "ACCEPT", 9, expected)


@pytest.mark.parametrize("run", [_verify_presented, _verify_ancestor],
                         ids=["presented", "ancestor"])
def test_only_a_boolean_revoked_accepts(run):
    """Invariant: of all answers, only status 200 with revoked: false is accepted."""
    accepted = []
    for status in STATUSES:
        for revoked in REVOKED_VALUES:
            entry = {k: v for k, v in (("http_status", status), ("revoked", revoked))
                     if v is not ABSENT}
            if run(entry)["result"] == "ACCEPT":
                accepted.append(repr(entry))
    assert accepted == [repr({"http_status": 200, "revoked": False})]
