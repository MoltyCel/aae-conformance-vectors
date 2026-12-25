"""tools/check_octa_reconcile.py must fail when a contributed file changes."""
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
XQ1 = "reconcile-vectors/xq-1-journal-only-decision.json"
XQ2 = "reconcile-vectors/xq-2-witness-backed-decision.json"
JOURNAL = "journal-2026-01-07.jsonl"


@pytest.fixture
def copy(tmp_path):
    base = tmp_path / "octa-reconcile"
    shutil.copytree(ROOT / "interop" / "octa-reconcile", base)
    return base


def run(base):
    r = subprocess.run([sys.executable, str(ROOT / "tools" / "check_octa_reconcile.py"), str(base)],
                       capture_output=True, text=True)
    return r.returncode, r.stdout


def replace(path, old, new):
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_bytes(text.replace(old, new, 1).encode("utf-8"))


def test_committed_files_pass(copy):
    code, out = run(copy)
    assert code == 0, out


@pytest.mark.parametrize("name, old, new, reason", [
    (XQ1, '"finding": "lookup_not_verified"', '"finding": "lookup_verified"', "findings: xq-1"),
    (XQ1, '"status": "proposed"', '"status": "frozen"', "pins: xq-1"),
    (XQ2, '"decision_seq": 0', '"decision_seq": 1', "findings: xq-2"),
    (XQ2, '"sha256": "49f7', '"sha256": "59f7', "inputs: xq-2"),
    (JOURNAL, '"allowed":true', '"allowed":false', "BROKEN CHAIN"),
    ("build_fixture.py", "T0 + 60", "T0 + 61", "rebuild:"),
])
def test_changed_file_fails(copy, name, old, new, reason):
    replace(copy / name, old, new)
    code, out = run(copy)
    assert code == 1 and reason in out, out


def test_wrong_finding_fails_even_with_the_pin_updated(copy):
    import hashlib
    path = copy / XQ1
    before = hashlib.sha256(path.read_bytes()).hexdigest()
    replace(path, '"finding": "lookup_not_verified"', '"finding": "lookup_verified"')
    replace(copy / "README.md", before, hashlib.sha256(path.read_bytes()).hexdigest())
    code, out = run(copy)
    assert code == 1 and "findings: xq-1" in out and not re.search("pins:", out), out


def test_removed_vector_fails(copy):
    (copy / XQ1).unlink()
    code, out = run(copy)
    assert code == 1 and "pins: README lists" in out, out
