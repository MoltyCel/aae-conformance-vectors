"""Submitted cases: the checker, the record and the CI script around them.

Each kind of invalid file is refused with its reason, and every published vector passes as a
case with the outcome it is published with. The records are compared with the rules of the
reporting format.
"""
from __future__ import annotations

import base64
import copy
import glob
import hashlib
import importlib.util
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


sc = _load("submitted_case", "tools/submitted_case.py")
ci = _load("submitted_cases_ci", ".github/scripts/submitted_cases_ci.py")


def _vector(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return json.load(fh)


def _case(kind, vector, outcome, rule=None):
    case = {"format": "aae-submitted-case/1", "id": "sample-case", "title": "Sample",
            "draft": "draft-kroehl-agentic-trust-aae-03", "kind": kind,
            "input": _vector(vector)["input"],
            "expected": {"outcome": outcome, "why": "The draft says so."},
            "source": {"author": "Test", "created": "2027-01-01"}, "license": "Apache-2.0"}
    if rule:
        case["expected"]["rule"] = rule
    return case


def _raw(case):
    return json.dumps(case, ensure_ascii=False).encode("utf-8")


PERMIT = _case("enforce_check", "vectors/enforce/01-type-form-matches-permit.json", "PERMIT")
REJECT = _case("native", "vectors/02-expired-not-after.json", "REJECT", "expired_not_after")


def _files(pattern):
    return [os.path.relpath(p, ROOT) for p in sorted(glob.glob(os.path.join(ROOT, pattern)))]


# --------------------------------------------------------------- valid cases pass

@pytest.mark.parametrize("rel", _files("vectors/*.json"))
def test_every_native_vector_is_a_valid_case_with_the_same_outcome(rel):
    want = _vector(rel)["expected"]
    case = _case("native", rel, want["result"], want.get("rejection_reason"))
    record = sc.run(_raw(case), "sample-case")
    assert record["comparison"]["outcome"] == "same"
    assert record["counts_as_control"] is (want["result"] == "REJECT")


@pytest.mark.parametrize("rel", _files("vectors/enforce/*.json"))
def test_every_enforce_vector_is_a_valid_case_with_the_same_outcome(rel):
    vector = _vector(rel)
    want = vector["expected"]
    outcome = want.get("verdict") or want.get("status") or "CALLER_ERROR"
    record = sc.run(_raw(_case(vector["kernel"], rel, outcome)), "sample-case")
    assert record["comparison"]["outcome"] == "same"
    if "core_digest" in want:
        assert record["observed"]["core_digest"] == want["core_digest"]


# --------------------------------------------------------------- invalid cases are refused

def _set(path, value):
    def change(case):
        node = case
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
    return change


def _drop(key):
    return lambda case: case.pop(key)


@pytest.mark.parametrize("change, reason", [
    (_drop("license"), "'license' is a required property"),
    (_drop("source"), "'source' is a required property"),
    (_drop("expected"), "'expected' is a required property"),
    (_set(["license"], "proprietary"), "license"),
    (_set(["draft"], "draft-kroehl-agentic-trust-aae-02"), "draft"),
    (_set(["expected", "outcome"], "DENY"), "expected/outcome"),
    (_set(["expected", "why"], ""), "expected/why"),
    (_set(["source", "uri"], "http://example.org/x"), "source/uri"),
    (_set(["id"], "Sample Case"), "id"),
    (_set(["id"], "other-case"), "differs from the directory name"),
    (_set(["extra"], 1), "extra"),
    (_set(["input", "context", "current_time"], "yesterday"), "current_time"),
    (_set(["input"], {}), "secured_aae"),
    (_set(["title"], "aa" + "e-0" + "4"), "names a revision"),
])
def test_an_invalid_case_is_refused_with_its_reason(change, reason):
    case = copy.deepcopy(REJECT)
    change(case)
    with pytest.raises(sc.InvalidCase) as info:
        sc.run(_raw(case), "sample-case")
    assert any(reason in p for p in info.value.problems), info.value.problems


@pytest.mark.parametrize("data, reason", [
    (b"[]", "not a JSON object"),
    (b"\xff", "UTF-8"),
    (b'{"a": 1, "a": 2}', "same member twice"),
    (b'{"a": NaN}', "NaN"),
    (b'{"a": ' + b"[" * 60 + b"]" * 60 + b"}", "nested deeper"),
    (b" " * (sc.MAX_BYTES + 1), "larger than"),
])
def test_a_broken_file_is_refused(data, reason):
    with pytest.raises(sc.InvalidCase) as info:
        sc.check(data)
    assert reason in str(info.value)


def test_extreme_nesting_is_refused():
    with pytest.raises(sc.InvalidCase):
        sc.check(b"[" * 30000)


def test_did_documents_only_with_native():
    case = copy.deepcopy(PERMIT)
    case["did_documents"] = {}
    with pytest.raises(sc.InvalidCase):
        sc.check(_raw(case))


# --------------------------------------------------------------- the record

def test_the_control_record_has_the_members_of_section_5_5():
    data = _raw(REJECT)
    record = sc.run(data, "sample-case", "https://example.org/run")
    fixture = record["fixture"]
    assert set(fixture) == {"fixture_id", "target_check", "input", "expected",
                            "why_must_fail", "provenance"}
    assert set(fixture["target_check"]) == {"check_id", "checker_revision", "config_digest"}
    assert fixture["expected"] == {"state": "fail", "rule": "expired_not_after"}
    assert set(fixture["provenance"]) == {"author", "created", "source", "license"}
    assert base64.b64decode(fixture["input"]["carry"]) == data
    result = record["result"]
    for member in ("fixture_id", "checker_revision", "config_digest", "state", "runner"):
        assert result[member]
    assert result["state"] == "fail" and "cause" not in result       # row 7
    assert result["other-verdict"] == result["discrimination"] == "unknown"
    assert record["counts_as_control"] is True


def test_a_case_expected_to_pass_is_no_control():
    record = sc.run(_raw(PERMIT), "sample-case")
    assert record["fixture"] is None and record["counts_as_control"] is False
    assert record["result"]["state"] == "pass"


def test_a_different_outcome_is_a_result():
    case = copy.deepcopy(PERMIT)
    case["expected"] = {"outcome": "DENY", "rule": "range", "why": "Expected otherwise."}
    record = sc.run(_raw(case), "sample-case")
    assert record["comparison"]["outcome"] == "different"
    assert record["result"]["state"] == "pass"
    assert record["counts_as_control"] is False


def test_the_right_outcome_under_another_rule_is_no_control():
    case = copy.deepcopy(REJECT)
    case["expected"]["rule"] = "revoked"
    record = sc.run(_raw(case), "sample-case")
    assert record["comparison"]["outcome"] == "same"
    assert record["comparison"]["rule_reported"] is False
    assert record["counts_as_control"] is False


def test_execution_evidence_is_out_of_scope_and_not_run():
    case = copy.deepcopy(PERMIT)
    case["requires"] = ["execution_evidence"]
    case["input"] = {"anything": True}
    record = sc.run(_raw(case), "sample-case", argv=["/nonexistent"])
    assert record["result"]["state"] == "not-exercised"
    assert record["result"]["cause"] == "out_of_scope"
    assert "other-verdict" not in record["result"]                   # row 6
    assert record["comparison"]["outcome"] == "not-compared"


def test_a_reference_without_an_answer_is_inconclusive():
    argv = [sys.executable, "-c", "raise SystemExit(3)"]
    record = sc.run(_raw(PERMIT), "sample-case", argv=argv)
    assert record["result"]["state"] == "inconclusive"
    assert record["result"]["cause"] == "failed"


def test_command_line(tmp_path):
    folder = tmp_path / "sample-case"
    folder.mkdir()
    path = folder / "case.json"
    path.write_bytes(_raw(REJECT))
    tool = os.path.join(ROOT, "tools", "submitted_case.py")
    got = subprocess.run([sys.executable, tool, "run", str(path)], capture_output=True, text=True)
    assert got.returncode == 0 and json.loads(got.stdout)["result"]["state"] == "fail"
    path.write_text("{}")
    got = subprocess.run([sys.executable, tool, "check", str(path)], capture_output=True, text=True)
    assert got.returncode == 1 and "INVALID" in got.stderr


# --------------------------------------------------------------- the CI script

class FakeGitHub:
    def __init__(self, blobs, files, comments=()):
        self.blobs, self.files, self.comments = blobs, files, list(comments)
        self.posted, self.statuses = [], []

    def __call__(self, path, *args, body=None):
        path = path.split("repos/o/r/", 1)[1]
        if body is not None and path.endswith("/comments"):
            self.posted.append(body["body"])
            self.comments.append({"user": {"login": ci.BOT}, "body": body["body"]})
            return {}
        if body is not None:
            self.statuses.append((path, body))
            return {}
        if path.startswith("pulls?"):
            return [{"number": 7, "state": "open", "head": {"sha": "h" * 40}}]
        if path.startswith("pulls/7/files"):
            return self.files
        if path.startswith("issues/7/comments"):
            return self.comments
        return {"content": base64.b64encode(self.blobs[path.split("/")[-1]]).decode()}


def _pipeline(monkeypatch, tmp_path, github):
    monkeypatch.setattr(ci, "gh", github)
    out = str(tmp_path / f"out{len(github.posted)}")
    total = ci.collect("o/r", out, None)
    ci.run_all(out, "https://example.org/run")
    ci.publish("o/r", out, "https://example.org/run")
    return total


def _entry(name, sha, status="added"):
    return {"filename": name, "sha": sha, "status": status}


def test_pipeline_posts_each_result_once(monkeypatch, tmp_path):
    github = FakeGitHub({"b1": _raw(REJECT), "b2": b"{}"},
                        [_entry("submissions/sample-case/case.json", "b1"),
                         _entry("submissions/broken/case.json", "b2"),
                         _entry("submissions/gone/case.json", "b3", "removed"),
                         _entry("submissions/../tools/case.json", "b3"),
                         _entry("tools/submitted_case.py", "b3")])
    assert _pipeline(monkeypatch, tmp_path, github) == 2
    assert len(github.posted) == 2
    assert "not run" in github.posted[0]
    assert "expects `REJECT`. Same outcome." in github.posted[1]
    assert github.statuses[0][0] == "statuses/" + "h" * 40
    assert github.statuses[0][1]["state"] == "failure"
    assert _pipeline(monkeypatch, tmp_path, github) == 0
    assert len(github.posted) == 2


def test_a_marker_from_someone_else_does_not_suppress_a_result(monkeypatch, tmp_path):
    data = _raw(REJECT)
    forged = ci.marker("sample-case", hashlib.sha256(data).hexdigest(), sc.reference_digest())
    github = FakeGitHub({"b1": data}, [_entry("submissions/sample-case/case.json", "b1")],
                        [{"user": {"login": "someone"}, "body": forged}])
    assert _pipeline(monkeypatch, tmp_path, github) == 1


def test_text_from_a_case_stays_inside_the_code_block(monkeypatch, tmp_path):
    case = copy.deepcopy(REJECT)
    case["title"] = "```\n@someone <!-- x --> [link](https://example.org)"
    github = FakeGitHub({"b1": _raw(case)}, [_entry("submissions/sample-case/case.json", "b1")])
    _pipeline(monkeypatch, tmp_path, github)
    before, block, after = github.posted[0].split("```")
    assert "@someone" not in before + after and "@someone" in block


def test_a_long_record_fits_into_a_comment(monkeypatch, tmp_path):
    case = copy.deepcopy(REJECT)
    case["source"]["mapping"] = "\U0001f600" * 2000
    case["input"]["context"]["pad"] = "x" * 18000
    github = FakeGitHub({"b1": _raw(case)}, [_entry("submissions/sample-case/case.json", "b1")])
    _pipeline(monkeypatch, tmp_path, github)
    assert len(github.posted[0]) < 65536 and github.posted[0].count("```") == 2


def test_the_workflow_reads_pull_requests_as_data_only():
    path = os.path.join(ROOT, ".github", "workflows", "submitted-cases.yml")
    with open(path, encoding="utf-8") as fh:
        code = "\n".join(line.split("#", 1)[0] for line in fh)
    for forbidden in ("ref:", "head.", "pull_request_target", "secrets."):
        assert forbidden not in code
    run_job, publish_job = code.split("\n  publish:")
    assert "write" not in run_job
    assert "submitted_cases_ci.py run" not in publish_job
