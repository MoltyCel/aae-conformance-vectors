"""tools/check_section_refs.py: the repository passes, and each kind of wrong section_ref fails.

Runs in CI with the other tests, so a vector that cites another revision of the draft than
the one README.md pins turns the conformance workflow red.
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil

import pytest

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
_spec = importlib.util.spec_from_file_location(
    "check_section_refs", os.path.join(ROOT, "tools", "check_section_refs.py"))
csr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(csr)

REV, _PUBLISHED = csr.pinned(ROOT)
PINNED = f"{csr.DRAFT}-{REV}"
V11 = "vectors/11-delegation-cascade-revocation.json"


def test_the_reserved_names_guard_knows_the_pinned_revision():
    spec = importlib.util.spec_from_file_location(
        "guard", os.path.join(ROOT, ".github", "scripts", "reserved_names_guard.py"))
    guard = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(guard)
    assert guard.PUBLISHED_MAX == int(REV)
    assert not guard.reserved(f"draft revision -{REV}")
    assert guard.reserved(f"draft revision -{int(REV) + 1:02d}")


@pytest.fixture
def copy(tmp_path):
    shutil.copy(os.path.join(ROOT, "README.md"), tmp_path)
    for part in ("vectors", "interop"):
        shutil.copytree(os.path.join(ROOT, part), tmp_path / part)
    return tmp_path


def set_ref(root, name, ref):
    path = root / name
    vector = json.loads(path.read_text(encoding="utf-8"))
    vector["section_ref"] = ref
    path.write_text(json.dumps(vector), encoding="utf-8")


def run(root):
    return csr.main(["--root", str(root)])


def test_the_repository_cites_the_pinned_revision(capsys):
    assert run(ROOT) == 0, capsys.readouterr().out


@pytest.mark.parametrize("name, ref, message", [
    (V11, f"{csr.DRAFT}-00 §5 step 9", "cites -00"),
    (V11, f"{PINNED} §5 step 2; same in -02", "cites -02"),
    (V11, f"{csr.DRAFT} §5 step 9", "without a revision"),
    (V11, "§5 step 9", "does not name"),
    (V11, f"{PINNED} §6.5 (Delegation Revocation), §5 step 9", "cites section 6.5"),
    ("vectors/enforce/11-exact-holds-permit.json", f"{csr.DRAFT}-02", "cites -02"),
    ("vectors/ete/X1-Z1-1.json", f"{csr.DRAFT}-02 §2.2.3", "cites -02"),
    ("vectors/resume/R01-P1-completed-reopen.json", f"{csr.DRAFT}-02 §2.4", "cites -02"),
    ("interop/psea/vectors/xp-1-aligned-principal.json",
     f"{csr.DRAFT}-00 Section 5 steps 1-7; draft-yossif-psea-02 Sections 2.5, 3.8", "cites -00"),
])
def test_a_wrong_section_ref_fails(copy, capsys, name, ref, message):
    set_ref(copy, name, ref)
    assert run(copy) == 1
    fails = [line for line in capsys.readouterr().out.splitlines() if line.startswith("FAIL")]
    assert len(fails) == 1 and name in fails[0] and message in fails[0], fails


def test_moving_the_pin_alone_fails(copy, monkeypatch):
    monkeypatch.setitem(csr.SECTIONS, "99", csr.SECTIONS[REV])
    readme = copy / "README.md"
    text = readme.read_text(encoding="utf-8")
    readme.write_text(text.replace(f"**Pinned draft revision:** [{PINNED}]",
                                   f"**Pinned draft revision:** [{csr.DRAFT}-99]"), encoding="utf-8")
    assert run(copy) == 1


@pytest.mark.parametrize("change", ["remove", "repeat"])
def test_the_readme_pins_exactly_one_revision(copy, change):
    readme = copy / "README.md"
    text = readme.read_text(encoding="utf-8")
    line = csr.PIN.search(text).group(0)
    readme.write_text(text.replace(line, "") if change == "remove" else text + "\n" + line + "\n",
                      encoding="utf-8")
    with pytest.raises(SystemExit, match="exactly once"):
        run(copy)
