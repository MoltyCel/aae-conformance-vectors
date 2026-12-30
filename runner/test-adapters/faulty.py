#!/usr/bin/env python3
"""A deliberately broken adapter for the runner tests.

    python3 runner/test-adapters/faulty.py MODE

Each MODE breaks the protocol, or the answer, in one specific way. Modes that answer at
all start from the reference adapter's response and then damage it, so every failure the
runners report is the one the mode introduced.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "adapters", "python-reference")))

import adapter as reference  # noqa: E402


def reference_response(req: dict) -> dict:
    if req["family"] == "native":
        return reference.handle_native(req)
    return reference.handle_enforce(req)


def payload_of(jws: str) -> dict:
    payload = jws.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def without_unknown_ancestor_status(req: dict) -> dict:
    """The request with every undetermined ancestor status replaced by `revoked: false`:
    an implementation that rejects a parent known to be revoked and lets an unknown
    status pass."""
    req = json.loads(json.dumps(req))
    ctx = req["input"]["context"]
    for jws in ctx.get("delegation_chain") or []:
        vc = payload_of(jws)
        if "revocation_check" not in vc["credentialSubject"]["aae"]["validity"]:
            continue
        responses = ctx.setdefault("revocation_responses", {})
        if "revoked" not in responses.get(vc["id"], {}):
            responses[vc["id"]] = {"http_status": 200, "revoked": False}
    return req


def without_leaf_revocation(req: dict) -> dict:
    """The request with `revoked: true` cleared for the presented AAE only: an
    implementation that queries the endpoint but ignores the member it returns."""
    leaf_id = payload_of(req["input"]["secured_aae"])["id"]
    req = json.loads(json.dumps(req))
    status = (req["input"]["context"].get("revocation_responses") or {}).get(leaf_id)
    if status and status.get("revoked"):
        status["revoked"] = False
    return req


def main() -> int:
    mode = sys.argv[1]
    raw = sys.stdin.read()

    if mode == "timeout":
        time.sleep(60)
        return 0
    if mode == "crash":
        print("adapter blew up on purpose", file=sys.stderr)
        return 3
    if mode == "malformed":
        sys.stdout.write("this is not JSON\n")
        return 0
    if mode == "empty":
        return 0
    if mode == "not-object":
        sys.stdout.write("[1, 2, 3]\n")
        return 0
    if mode == "error":
        json.dump({"error": "not implemented"}, sys.stdout)
        return 0

    req = json.loads(raw)
    if mode in ("leaf-ignores-revoked", "ancestor-unknown-passes"):
        if req["family"] == "native":
            req = (without_leaf_revocation if mode == "leaf-ignores-revoked"
                   else without_unknown_ancestor_status)(req)
        json.dump(reference_response(req), sys.stdout)
        return 0
    resp = reference_response(req)

    if mode == "wrong-result":
        if req["family"] == "native":
            resp["result"] = "REJECT" if resp["result"] == "ACCEPT" else "ACCEPT"
        elif "verdict" in resp:
            resp["verdict"] = "PERMIT" if resp["verdict"] != "PERMIT" else "DENY"
        elif "status" in resp:
            resp["status"] = "REJECTED" if resp["status"] == "RATIFIED" else "RATIFIED"
        else:
            resp = {"status": "RATIFIED", "core_digest": "sha256:" + "0" * 64,
                    "ratifies": "sha256:" + "0" * 64, "authority": None}
    elif mode == "wrong-step":
        if req["family"] == "native":
            resp["verification_step"] += 1
    elif mode == "wrong-digest":
        if "core_digest" in resp:
            resp["core_digest"] = "sha256:" + "0" * 64
    elif mode == "missing-field":
        resp.pop("verification_step", None)
        resp.pop("core_digest", None)
    elif mode == "string-step":
        if "verification_step" in resp:
            resp["verification_step"] = str(resp["verification_step"])
    elif mode == "key-order":
        # Digest over the input as serialised, not canonicalised: depends on key order.
        if req.get("kernel") == "enforce_check":
            blob = json.dumps(req["input"], separators=(",", ":")).encode()
            if req["variant"] == "as-committed":
                pass  # keep the correct digest so only the determinism check can catch it
            else:
                resp["core_digest"] = "sha256:" + hashlib.sha256(blob).hexdigest()
    else:
        print(f"unknown mode {mode}", file=sys.stderr)
        return 2

    json.dump(resp, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
