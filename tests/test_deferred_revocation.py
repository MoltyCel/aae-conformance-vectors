"""No vector asks a relying party to accept an AAE that carries revocation_check.

draft-kroehl-agentic-trust-aae-03 defers the revocation lookup. Until it is available, a
conforming implementation rejects an AAE carrying revocation_check fail-closed at step 8
(§5.2, §7.5). Such a verifier has to match every vector that presents a secured AAE, so
this module runs the reference verifier with its step 8 replaced by that rejection.
"""
from __future__ import annotations

import glob
import importlib.util
import json
import os

import pytest

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
_spec = importlib.util.spec_from_file_location(
    "python_verify_deferred", os.path.join(ROOT, "examples", "python-verify.py"))
verifier = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verifier)


def _requests() -> list:
    out = []
    for pattern in ("vectors/*.json", "vectors/resume/*.json"):
        for path in sorted(glob.glob(os.path.join(ROOT, pattern))):
            with open(path, encoding="utf-8") as fh:
                vector = json.load(fh)
            if "secured_aae" in vector["input"]:
                out.append(pytest.param(vector, id=os.path.basename(path)))
    return out


REQUESTS = _requests()


def _reject_without_lookup(vc, ctx, step, revoked_reason="revoked"):
    if "revocation_check" in vc["credentialSubject"]["aae"]["validity"]:
        raise verifier.Reject(step, "revocation_check_not_performed")


def test_the_requests_include_vectors_that_reach_step_8():
    assert any(p.values[0]["expected"]["verification_step"] == 8 for p in REQUESTS)


@pytest.mark.parametrize("vector", REQUESTS)
def test_a_verifier_without_the_lookup_matches(vector, monkeypatch):
    monkeypatch.setattr(verifier, "check_revocation", _reject_without_lookup)
    got = verifier.verify(vector["input"]["secured_aae"], vector["input"]["context"])
    want = vector["expected"]
    assert (got["result"], got["verification_step"]) == (want["result"], want["verification_step"])
