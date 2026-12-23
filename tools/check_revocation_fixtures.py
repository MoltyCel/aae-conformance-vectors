#!/usr/bin/env python3
"""Build or check the fixture class fixtures/revocation-report-without-lookup-v1/.

An AAE with validity.revocation_check obliges the relying party to query the endpoint at
step 8 (-00 §2.4, §5 step 8). The reference verifier reads the endpoint's answer from
context.revocation_responses. An entry that carries http_status records a lookup: the
endpoint was asked and answered with that status. An entry without http_status is a status
report with no recorded lookup. These fixtures run the AAE of vector 04 against both forms.

    python3 tools/check_revocation_fixtures.py           # check; exit 0 if every case gives
                                                         # its recorded result
    python3 tools/check_revocation_fixtures.py --strict  # compare against the expected result
                                                         # only; exit 1 while a known deviation
                                                         # is open
    python3 tools/check_revocation_fixtures.py --write   # rebuild inputs, expected.json and
                                                         # the sha256 table in manifest.json
                                                         # (README is not touched)

Expected result for a report with no recorded lookup that would let the AAE pass: REJECT at
step 8, revocation_status_indeterminate, the result the reference verifier already gives
when the entry is missing. A report of revoked without a recorded lookup is rejected as
revoked, as vector 11 expects for an ancestor. The reference verifier at the build commit
accepts two of the report cases;
expected.json records that as "observed" with known_deviation true. The default run checks
the observed result, so it stays green and turns red when the verifier changes. --strict
shows the deviation.

Requires `cryptography`, as examples/python-verify.py does.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "fixtures" / "revocation-report-without-lookup-v1"
SOURCE_VECTOR = "vectors/04-revocation-endpoint-5xx.json"

INDETERMINATE = {"result": "REJECT", "verification_step": 8,
                 "rejection_reason": "revocation_status_indeterminate"}

# (id, group, revocation_responses entry or None for no entry, note, expected)
CASES = [
    ("R01", "report", {"revoked": False},
     "reports not revoked, no recorded lookup", INDETERMINATE),
    ("R02", "report", {},
     "entry present, nothing reported, no recorded lookup", INDETERMINATE),
    ("R03", "report", {"revoked": True},
     "reports revoked, no recorded lookup (the form vector 11 uses for an ancestor)",
     {"result": "REJECT", "verification_step": 8, "rejection_reason": "revoked"}),
    ("C01", "control", None,
     "no entry for the AAE", INDETERMINATE),
    ("C02", "control", {"http_status": 200, "revoked": False},
     "recorded lookup, 200, not revoked",
     {"result": "ACCEPT", "verification_step": 8, "rejection_reason": None}),
    ("C03", "control", {"http_status": 200, "revoked": True},
     "recorded lookup, 200, revoked",
     {"result": "REJECT", "verification_step": 8, "rejection_reason": "revoked"}),
    ("C04", "control", {"http_status": 503},
     "recorded lookup, 503 (the context of vector 04)", INDETERMINATE),
]


def load_verifier():
    spec = importlib.util.spec_from_file_location("python_verify",
                                                  ROOT / "examples" / "python-verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def source() -> dict:
    return json.loads((ROOT / SOURCE_VECTOR).read_text(encoding="utf-8"))


def build_context(base: dict, aae_id: str, entry) -> dict:
    ctx = copy.deepcopy(base)
    ctx["revocation_responses"] = {} if entry is None else {aae_id: entry}
    return ctx


def run(pv, jws: str, ctx: dict) -> dict:
    got = pv.verify(jws, ctx)
    return {k: got.get(k) for k in ("result", "verification_step", "rejection_reason")}


def aae_id(jws: str) -> str:
    import base64
    body = jws.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))["id"]


def write_json(path: Path, obj, **kwargs) -> None:
    """Same bytes on every platform: UTF-8 and LF, never the platform defaults."""
    path.write_bytes((json.dumps(obj, indent=2, **kwargs) + "\n").encode("utf-8"))


def write(pv) -> None:
    vec = source()
    jws = vec["input"]["secured_aae"]
    vid = aae_id(jws)
    (FIX / "cases").mkdir(parents=True, exist_ok=True)
    (FIX / "aae.jws").write_bytes(jws.encode("ascii"))  # no trailing newline
    cases = []
    for cid, group, entry, note, expected in CASES:
        ctx = build_context(vec["input"]["context"], vid, entry)
        write_json(FIX / "cases" / f"{cid}.json", ctx)
        observed = run(pv, jws, ctx)
        cases.append({"id": cid, "group": group, "context": f"cases/{cid}.json",
                      "note": note, "expected": expected, "observed": observed,
                      "known_deviation": observed != expected})
    write_json(FIX / "expected.json", {
        "fixture": "revocation-report-without-lookup-v1", "aae": "aae.jws",
        "observed_by": "examples/python-verify.py verify()", "cases": cases})
    rels = ["aae.jws", "expected.json"] + [f"cases/{c[0]}.json" for c in CASES]
    manifest = (json.loads((FIX / "manifest.json").read_text(encoding="utf-8"))
                if (FIX / "manifest.json").exists() else {})
    manifest["known_deviations"] = [c["id"] for c in cases if c["known_deviation"]]
    manifest["sha256"] = {r: hashlib.sha256((FIX / r).read_bytes()).hexdigest()
                          for r in sorted(rels)}
    write_json(FIX / "manifest.json", manifest, ensure_ascii=False)


def fmt(r: dict) -> str:
    return f"{r['result']} @ {r['verification_step']}" + (
        f" ({r['rejection_reason']})" if r["rejection_reason"] else "")


def check(pv, strict: bool) -> int:
    manifest = json.loads((FIX / "manifest.json").read_text(encoding="utf-8"))
    fails = 0
    for rel, want in manifest["sha256"].items():
        got = hashlib.sha256((FIX / rel).read_bytes()).hexdigest()
        if got != want:
            print(f"FAIL  {rel}: sha256 {got} != manifest {want}")
            fails += 1
    data = json.loads((FIX / "expected.json").read_text(encoding="utf-8"))
    jws = (FIX / data["aae"]).read_text(encoding="utf-8")
    by_id = {c["id"]: c for c in data["cases"]}
    deviations = 0
    for cid, group, entry, _, expected in CASES:
        case = by_id[cid]
        ctx = json.loads((FIX / case["context"]).read_text(encoding="utf-8"))
        if case["expected"] != expected or ctx.get("revocation_responses") != (
                {} if entry is None else {aae_id(jws): entry}):
            print(f"FAIL  {cid}: committed case differs from the definition in this script")
            fails += 1
            continue
        got = run(pv, jws, ctx)
        shown = json.dumps(entry) if entry is not None else "(no entry)"
        if strict:
            ok = got == case["expected"]
            label = "PASS" if ok else "DEVIATES"
            print(f"{label:8}  {cid}  {group:7}  {shown:38} expected {fmt(case['expected'])}"
                  + ("" if ok else f", got {fmt(got)}"))
            if not ok:
                deviations += 1
            continue
        ok = got == case["observed"]
        if ok and case["known_deviation"]:
            label = "KNOWN-DEVIATION"
        elif ok and case["observed"] == case["expected"]:
            label = "PASS"
        else:
            label = "FAIL"
        print(f"{label:15}  {cid}  {group:7}  {shown:38} {fmt(got)}"
              + (f"; expected {fmt(case['expected'])}" if case["known_deviation"] else ""))
        if label == "FAIL":
            print(f"      recorded {fmt(case['observed'])}, got {fmt(got)}")
            fails += 1
        elif label == "KNOWN-DEVIATION":
            deviations += 1
    total = len(CASES)
    if strict:
        print(f"{total - deviations}/{total} revocation-report fixtures give the expected result"
              + (f", {deviations} deviate" if deviations else ""))
        return 1 if (fails or deviations) else 0
    if fails:
        print(f"{fails} failure(s) in revocation-report fixtures")
        return 1
    print(f"{total}/{total} revocation-report fixtures give their recorded result, "
          f"{deviations} of them a known deviation from the expected result")
    return 0


def main() -> int:
    pv = load_verifier()
    if "--write" in sys.argv[1:]:
        write(pv)
        return 0
    return check(pv, strict="--strict" in sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main())
