#!/usr/bin/env python3
"""Check the contributed vectors in interop/octa-reconcile/. Stdlib only; writes nothing there.

    python3 tools/check_octa_reconcile.py          # exit 0 if every check holds, 1 otherwise
    python3 tools/check_octa_reconcile.py <dir>    # the same for a copy of the directory

The contribution's own commands (its README, "How to check") cover the two .jsonl files.
They do not read reconcile-vectors/*.json. This script covers what they leave open:

  1. pins      the journal, the witness log and every vector file match the SHA-256 table in
               the contribution's README, and no file is missing from that table
  2. inputs    each vector's input.journal.sha256 and input.witness.sha256 match the file
               they name
  3. findings  verify_reconcile.py exits 0, and the finding it prints for a vector's
               decision_seq equals expected.finding and differs from expected.never
  4. rebuild   build_fixture.py, run in a scratch directory, gives the committed .jsonl bytes
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT = ROOT / "interop" / "octa-reconcile"
PIN_ROW = re.compile(r"^\| (journal|witness|xq-\d+) \| `([0-9a-f]{64})` \|$", re.M)
FINDING = re.compile(r"^decision seq=(\d+) .*-> (\S+)  \[", re.M)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pin_name(path: Path) -> str:
    """journal-2026-01-07.jsonl -> journal, xq-1-journal-only-decision.json -> xq-1"""
    m = re.match(r"journal|witness|xq-\d+", path.name)
    return m.group(0) if m else path.name


def check(base: Path) -> list[str]:
    errors: list[str] = []
    logs = sorted(base.glob("*.jsonl"))
    vectors = sorted((base / "reconcile-vectors").glob("*.json"))

    pins = dict(PIN_ROW.findall((base / "README.md").read_text(encoding="utf-8")))
    names = [pin_name(p) for p in logs + vectors]
    if sorted(names) != sorted(pins):
        errors.append(f"pins: README lists {sorted(pins)}, directory holds {sorted(names)}")
    for path, name in zip(logs + vectors, names):
        if name in pins and sha256(path) != pins[name]:
            errors.append(f"pins: {path.name}: sha256 {sha256(path)} != README {pins[name]}")

    run = subprocess.run([sys.executable, "verify_reconcile.py"], cwd=base,
                         capture_output=True, text=True)
    if run.returncode != 0:
        errors.append(f"findings: verify_reconcile.py exit {run.returncode}: "
                      f"{(run.stdout + run.stderr).strip()}")
    findings = {int(seq): finding for seq, finding in FINDING.findall(run.stdout)}

    covered = set()
    for path in vectors:
        vec = json.loads(path.read_text(encoding="utf-8"))
        for role in ("journal", "witness"):
            ref = vec["input"][role]
            target = path.parent / ref["path"]
            if not target.is_file() or sha256(target) != ref["sha256"]:
                errors.append(f"inputs: {path.name}: input.{role}.sha256 does not match "
                              f"{ref['path']}")
        seq, expected = vec["input"]["decision_seq"], vec["expected"]
        covered.add(seq)
        got = findings.get(seq)
        if got != expected["finding"] or got == expected.get("never"):
            errors.append(f"findings: {path.name}: decision {seq}: verifier gives {got}, "
                          f"vector expects {expected}")
    if covered != set(findings):
        errors.append(f"findings: vectors cover decisions {sorted(covered)}, "
                      f"verifier reports {sorted(findings)}")

    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([sys.executable, str((base / "build_fixture.py").resolve())], cwd=tmp,
                       check=True, capture_output=True)
        rebuilt = {p.name: p.read_bytes() for p in Path(tmp).glob("*.jsonl")}
    if rebuilt != {p.name: p.read_bytes() for p in logs}:
        errors.append("rebuild: build_fixture.py does not reproduce the committed .jsonl files")

    if not errors:
        print(f"{len(vectors)}/{len(vectors)} octa-reconcile vectors match the verifier's "
              f"findings; {len(names)} files match their pins; .jsonl files rebuild "
              "byte for byte")
    return errors


def main() -> int:
    errors = check(Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT)
    for e in errors:
        print(f"FAIL  {e}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
