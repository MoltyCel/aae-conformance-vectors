#!/usr/bin/env python3
"""Build or check the fixture class fixtures/integer-encoding-v1/.

One integer, written as different JSON number tokens, read by two runtimes. A parser that
keeps integers and floats apart (Python's json) and a parser that turns every number into
one IEEE 754 double (JavaScript's JSON.parse) can agree on the RFC 8785 digest of a value
and still disagree on whether the value is an integer. The fixtures pin the token bytes
and the result the reference implementations in examples/ give for each.

    python3 tools/check_integer_fixtures.py          # check, exit 0 only if every case passes
    python3 tools/check_integer_fixtures.py --write  # rebuild inputs, expected.json, manifest.json
                                                     # (README files are not touched)

Two groups:

  payload  the I-JSON gate in front of the composition action digest
           (examples/composition-verify.py, recompute_action_digest)
  enforce  the range predicate of the enforce kernel 3.0
           (examples/enforce-verify.py, enforce_check)

Requires `jcs` and `cryptography`, as the two reference implementations do.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "fixtures" / "integer-encoding-v1"


def load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Payload group: {"amount_minor": <token>, "currency": "CHF"} through the I-JSON gate.
PAYLOAD_CASES = [
    ("P01", "250000", "integer in plain form"),
    ("P02", "250000.0", "same value with a zero fraction"),
    ("P03", "2.5e5", "same value in exponent notation"),
    ("P04", "9007199254740991", "largest safe integer, 2^53 - 1"),
    ("P05", "9007199254740992", "2^53, first integer outside the safe range"),
    ("P06", "9007199254740993", "2^53 + 1, which a double reads as 2^53"),
    ("P07", "-0", "negative zero"),
    ("P08", '"250000"', "the digits as a JSON string"),
]

# Enforce group: the transaction of enforce vector 15 with <token> as amount, against
# the same mandate (range lo 0, hi 1000).
ENFORCE_CASES = [
    ("E01", "1000", "integer at the upper bound"),
    ("E02", "1000.0", "same value with a zero fraction"),
    ("E03", "1e3", "same value in exponent notation"),
    ("E04", "-0", "negative zero against lo 0"),
    ("E05", "9007199254740993", "2^53 + 1, outside the kernel bound"),
]

ENFORCE_TX = ('{"action":{"verb":"transfer","asset":"USDC","chain":"base"},'
              '"to":"0xABCDEF0123456789ABCDEF0123456789ABCDEF01","amount":%s,"region":"CH"}')
PAYLOAD_TX = '{"amount_minor":%s,"currency":"CHF"}'


def payload_result(cv, raw: bytes) -> dict:
    value = json.loads(raw)
    try:
        octets = cv.recompute_action_digest(value)
    except ValueError as exc:
        return {"result": "refuse", "reason": "payload_not_i_json",
                "detail": str(exc).split(": ", 1)[-1]}
    import jcs
    return {"result": "accept", "canonical": jcs.canonicalize(value).decode("ascii"),
            "action_digest_hex": octets.hex()}


def enforce_result(ev, mandate: dict, raw: bytes) -> dict:
    r = ev.enforce_check(mandate, json.loads(raw))
    rng = [t for t in r["trace"] if t["predicate"] == "range"]
    return {"verdict": r["verdict"], "core_digest": r["core_digest"],
            "transaction_digest": r["core"]["transaction_digest"],
            "trace": [{"predicate": "range", "field": t["field"], "result": t["result"]}
                      for t in rng]}


def files():
    for cid, tok, _ in PAYLOAD_CASES:
        yield "payload", cid, (PAYLOAD_TX % tok).encode("ascii")
    for cid, tok, _ in ENFORCE_CASES:
        yield "enforce", cid, (ENFORCE_TX % tok).encode("ascii")


def mandate() -> dict:
    vec = json.loads((ROOT / "vectors/enforce/15-range-holds-at-the-upper-bound-permit.json")
                     .read_text(encoding="utf-8"))
    return vec["input"]["mandate"]


def compute(cv, ev) -> dict:
    m = json.loads((FIX / "enforce" / "mandate.json").read_bytes())
    out = {}
    for group, cid, _ in files():
        raw = (FIX / group / f"{cid}.json").read_bytes()
        out[cid] = payload_result(cv, raw) if group == "payload" else enforce_result(ev, m, raw)
    return out


def write_json(path: Path, obj, **kwargs) -> None:
    """Same bytes on every platform: UTF-8 and LF, never the platform defaults."""
    path.write_bytes((json.dumps(obj, indent=2, **kwargs) + "\n").encode("utf-8"))


def write(cv, ev) -> None:
    (FIX / "payload").mkdir(parents=True, exist_ok=True)
    (FIX / "enforce").mkdir(parents=True, exist_ok=True)
    write_json(FIX / "enforce" / "mandate.json", mandate(), ensure_ascii=False)
    for group, cid, raw in files():
        (FIX / group / f"{cid}.json").write_bytes(raw)   # no trailing newline: bytes are pinned
    results = compute(cv, ev)
    labels = {cid: (tok, note) for cid, tok, note in PAYLOAD_CASES + ENFORCE_CASES}
    expected = {
        "fixture": "integer-encoding-v1",
        "cases": [{"id": cid, "group": group, "input": f"{group}/{cid}.json",
                   "token": labels[cid][0], "note": labels[cid][1],
                   "expected": results[cid]} for group, cid, _ in files()],
    }
    write_json(FIX / "expected.json", expected)
    hashes = {f"{g}/{cid}.json": hashlib.sha256((FIX / g / f"{cid}.json").read_bytes()).hexdigest()
              for g, cid, _ in files()}
    hashes["enforce/mandate.json"] = hashlib.sha256(
        (FIX / "enforce" / "mandate.json").read_bytes()).hexdigest()
    hashes["expected.json"] = hashlib.sha256((FIX / "expected.json").read_bytes()).hexdigest()
    manifest = (json.loads((FIX / "manifest.json").read_text(encoding="utf-8"))
                if (FIX / "manifest.json").exists() else {})
    manifest["sha256"] = dict(sorted(hashes.items()))
    write_json(FIX / "manifest.json", manifest, ensure_ascii=False)


def check(cv, ev) -> int:
    manifest = json.loads((FIX / "manifest.json").read_text(encoding="utf-8"))
    fails = 0
    for rel, want in manifest["sha256"].items():
        got = hashlib.sha256((FIX / rel).read_bytes()).hexdigest()
        if got != want:
            print(f"FAIL  {rel}: sha256 {got} != manifest {want}")
            fails += 1
    recorded = json.loads((FIX / "expected.json").read_text(encoding="utf-8"))
    expected = {c["id"]: c for c in recorded["cases"]}
    results = compute(cv, ev)
    for group, cid, raw in files():
        case = expected[cid]
        if raw != (FIX / case["input"]).read_bytes():
            print(f"FAIL  {cid}: input bytes differ from the token {case['token']}")
            fails += 1
            continue
        ok = results[cid] == case["expected"]
        exp = case["expected"]
        summary = (f"{exp['result']}" + (f" ({exp['reason']})" if "reason" in exp else "")
                   if group == "payload" else exp["verdict"])
        print(f"{'PASS' if ok else 'FAIL'}  {cid}  {group:7}  {case['token']:<20} {summary}")
        if not ok:
            print(f"      expected {json.dumps(exp)}\n      got      {json.dumps(results[cid])}")
            fails += 1
    total = len(PAYLOAD_CASES) + len(ENFORCE_CASES)
    print(f"{total - min(fails, total)}/{total} integer-encoding fixtures passed"
          if not fails else f"{fails} failure(s) in integer-encoding fixtures")
    return 1 if fails else 0


def main() -> int:
    cv = load("composition_verify", "examples/composition-verify.py")
    ev = load("enforce_verify", "examples/enforce-verify.py")
    if "--write" in sys.argv[1:]:
        write(cv, ev)
        return 0
    return check(cv, ev)


if __name__ == "__main__":
    sys.exit(main())
