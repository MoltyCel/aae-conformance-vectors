#!/usr/bin/env python3
"""Check a submitted case and run it against the reference verifiers.

    python3 tools/submitted_case.py check submissions/<id>/case.json
    python3 tools/submitted_case.py run   submissions/<id>/case.json [--out record.json]

`check` validates the file. `run` validates it, sends the input once through
adapters/python-reference/adapter.py and prints a record.

The record follows the Agent Conformance Reporting Format v0.1,
https://lists.w3.org/Archives/Public/public-agent-conformance/2026Sep/0087.html :
`result` is a per-check record (section 1) with the members section 5.5 asks of a control
result, and `fixture` is the control fixture record of section 5.5. Section 5.5 admits only
controls built to fail, so `fixture` is null where the submitter expects an authorizing
outcome.

The declared check is "the reference authorizes the submitted input". ACCEPT, PERMIT and
RATIFIED are the state pass; REJECT, DENY, PENDING, REJECTED and CALLER_ERROR are fail.

Exit status of `run`: 0 when a record was written, also where the outcome differs from the
one the submitter expects; 1 when the file is not a valid case.

Requires `jsonschema` and the packages of the reference adapter.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
import platform
import subprocess
import sys
from datetime import datetime

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(ROOT, "runner", "python"))

import jcs  # noqa: E402
import jsonschema  # noqa: E402

from aae_conformance import PROTOCOL, RUNNER_VERSION  # noqa: E402
from aae_conformance.runner import invoke, load_did_documents  # noqa: E402

MAX_BYTES = 32 * 1024
MAX_DEPTH = 40
TIMEOUT = 10.0
CHECK_ID = "reference-authorizes-input"
FORMAT_URI = "https://lists.w3.org/Archives/Public/public-agent-conformance/2026Sep/0087.html"
REFERENCE_FILES = ("adapters/python-reference/adapter.py", "examples/enforce-verify.py",
                   "examples/python-verify.py")
AUTHORIZING = ("ACCEPT", "PERMIT", "RATIFIED")
OUTCOMES = {"native": ("ACCEPT", "REJECT"), "enforce_check": ("PERMIT", "DENY", "PENDING"),
            "ratify": ("RATIFIED", "REJECTED")}
KERNEL_VERSION = "3.0"
DOMAIN_TAGS = {"action": "aae:enforce-action:v1", "mandate": "aae:enforce-mandate:v1",
               "transaction": "aae:enforce-transaction:v1", "core": "aae:enforce-core:v1"}


class InvalidCase(Exception):
    def __init__(self, problems):
        super().__init__("; ".join(problems))
        self.problems = list(problems)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _guard():
    spec = importlib.util.spec_from_file_location(
        "reserved_names_guard",
        os.path.join(ROOT, ".github", "scripts", "reserved_names_guard.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _schema(name: str) -> dict:
    with open(os.path.join(ROOT, "schema", name), encoding="utf-8") as fh:
        return json.load(fh)


# ------------------------------------------------------------------------------ parsing

def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("an object names the same member twice")
        out[key] = value
    return out


def _no_constant(_name):
    raise ValueError("NaN and Infinity are not JSON numbers")


def _depth(value) -> int:
    deepest, stack = 0, [(value, 1)]
    while stack:
        node, level = stack.pop()
        deepest = max(deepest, level)
        if isinstance(node, dict):
            stack.extend((v, level + 1) for v in node.values())
        elif isinstance(node, list):
            stack.extend((v, level + 1) for v in node)
    return deepest


def _strings(value):
    stack = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            yield node
        elif isinstance(node, dict):
            stack.extend(node.keys())
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)


def parse(data: bytes) -> dict:
    if len(data) > MAX_BYTES:
        raise InvalidCase([f"the file is larger than {MAX_BYTES} bytes"])
    try:
        case = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates,
                          parse_constant=_no_constant)
    except RecursionError:
        raise InvalidCase([f"nested deeper than {MAX_DEPTH} levels"])
    except ValueError as exc:
        raise InvalidCase([f"not valid JSON in UTF-8: {exc}"])
    if not isinstance(case, dict):
        raise InvalidCase(["the file is not a JSON object"])
    if _depth(case) > MAX_DEPTH:
        raise InvalidCase([f"nested deeper than {MAX_DEPTH} levels"])
    return case


def _input_schema(kind: str) -> dict:
    if kind == "native":
        return _schema("vector-schema.json")["properties"]["input"]
    full = _schema("enforce-vector-schema.json")
    for rule in full["allOf"]:
        if rule["if"]["properties"].get("kernel", {}).get("const") == kind:
            return {"allOf": [full["properties"]["input"], rule["then"]["properties"]["input"]]}
    raise AssertionError(f"no input definition for {kind}")


def _errors(schema: dict, value, prefix: str) -> list:
    out = []
    for err in jsonschema.Draft202012Validator(schema).iter_errors(value):
        where = "/".join([prefix] + [str(p) for p in err.absolute_path]).strip("/")
        out.append(f"{where or 'case'}: {err.message[:300]}")
    return sorted(out)


def _has_time(value) -> bool:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).tzinfo is not None
    except ValueError:
        return False


def check(data: bytes, directory: str | None = None) -> dict:
    """The parsed case, or InvalidCase with every problem found."""
    case = parse(data)
    problems = _errors(_schema("submitted-case-schema.json"), case, "")
    if not problems and "execution_evidence" not in case.get("requires", []):
        problems = _errors(_input_schema(case["kind"]), case["input"], "input")
        if not problems and case["kind"] == "native" \
                and not _has_time(case["input"]["context"]["current_time"]):
            problems = ["input/context/current_time: not a date-time with a UTC offset"]
    if directory is not None and case.get("id") != directory:
        problems.append("id: differs from the directory name")
    if any(_guard().CONTENT.search(s) for s in _strings(case)):
        problems.append("the case names a revision of the draft other than the published ones")
    if not problems:
        try:
            jcs.canonicalize(case["input"])
        except Exception:
            problems.append("input: cannot be canonicalized under RFC 8785")
    if problems:
        raise InvalidCase(problems)
    return case


# ------------------------------------------------------------------------------ running

def reference_digest() -> str:
    """Identifies the reference by its source files, independent of unrelated commits."""
    lines = []
    for rel in REFERENCE_FILES:
        with open(os.path.join(ROOT, rel), "rb") as fh:
            lines.append(f"{sha256(fh.read())} {rel}\n")
    return sha256("".join(lines).encode("utf-8"))


def checker_revision() -> str:
    try:
        return subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], check=True,
                              capture_output=True, text=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return f"sha256:{reference_digest()}"


def request_for(case: dict, did_documents: dict) -> dict:
    request = {"protocol": PROTOCOL, "vector_id": case["id"],
               "vector_file": f"submissions/{case['id']}/case.json",
               "section_ref": case["draft"], "input": case["input"]}
    if case["kind"] == "native":
        request.update(family="native", did_documents=did_documents,
                       did_documents_dir=os.path.join(ROOT, "testkeys", "did-documents"))
    else:
        request.update(family="enforce", kernel=case["kind"], kernel_version=KERNEL_VERSION,
                       domain_tags=DOMAIN_TAGS, variant="as-committed")
    return request


def observe(kind: str, response: dict) -> dict:
    """Outcome and reported rules from an adapter response. Outcome None: no conclusion."""
    if response.get("error") is not None:
        return {"outcome": None, "rules": []}
    if kind == "native":
        rules = []
        if response.get("result") == "REJECT":
            rules = [response.get("rejection_reason"), f"step-{response.get('verification_step')}"]
        seen = {"outcome": response.get("result"), "rules": rules,
                "verification_step": response.get("verification_step")}
    elif "caller_error" in response:
        return {"outcome": "CALLER_ERROR", "rules": ["caller_error"],
                "message": str(response["caller_error"])[:300]}
    else:
        rules = []
        for entry in response.get("trace") or []:
            # An unknown constraint type appears here as the case wrote it.
            name = str(entry["predicate"])[:100]
            if entry["result"] == "FAIL" and name not in rules and len(rules) < 20:
                rules.append(name)
        outcome = response.get("verdict" if kind == "enforce_check" else "status")
        if outcome == "PENDING":
            rules = ["disposition"]
        seen = {"outcome": outcome, "rules": rules, "core_digest": response.get("core_digest")}
        if kind == "enforce_check":
            seen["grant_index"] = response.get("grant_index")
    if seen["outcome"] not in OUTCOMES[kind]:
        return {"outcome": None, "rules": []}
    return seen


def _fixture(case: dict, data: bytes, revision: str, config: str) -> dict:
    source = case["source"]
    out = {
        "fixture_id": case["id"],
        "target_check": {"check_id": CHECK_ID, "checker_revision": revision,
                         "config_digest": config},
        "input": {"carry": base64.b64encode(data).decode("ascii")},  # the case file itself
        "expected": {"state": "fail", "rule": case["expected"].get("rule")},
        "why_must_fail": case["expected"]["why"],
        "provenance": {"author": source["author"], "created": source["created"],
                       "source": source.get("uri"), "license": case["license"]},
    }
    if "derived_from" in source:
        out["derived_from"] = source["derived_from"]
    return out


def run(data: bytes, directory: str | None = None, run_url: str | None = None,
        argv: list | None = None) -> dict:
    """Validate and run one case. Returns the record; raises InvalidCase."""
    case = check(data, directory)
    kind, expected = case["kind"], case["expected"]
    did_documents = {**load_did_documents(ROOT), **case.get("did_documents", {})}
    revision = checker_revision()
    config = sha256(jcs.canonicalize({
        "protocol": PROTOCOL, "kind": kind, "reference": reference_digest(),
        **({"did_documents": did_documents} if kind == "native"
           else {"kernel_version": KERNEL_VERSION, "domain_tags": DOMAIN_TAGS})}))

    result = {"fixture_id": case["id"], "check_id": CHECK_ID, "checker_revision": revision,
              "config_digest": config}
    observed, message = {"outcome": None, "rules": []}, None
    if "execution_evidence" in case.get("requires", []):
        state, cause = "not-exercised", "out_of_scope"
        message = ("The case asks for evidence about the execution of an action. The draft "
                   "decides whether an action is authorized, so the case was not run.")
    else:
        response, problem = invoke(
            argv or [sys.executable, os.path.join(ROOT, REFERENCE_FILES[0])],
            request_for(case, did_documents), TIMEOUT)
        if problem is None:
            observed = observe(kind, response)
        if observed["outcome"] is None:
            state, cause = "inconclusive", "failed"
            message = "The reference verifier did not answer for this input."
        else:
            state = "pass" if observed["outcome"] in AUTHORIZING else "fail"
            cause = None

    result["state"] = state
    if cause:
        result["cause"] = cause
    else:
        result.update({"other-verdict": "unknown", "discrimination": "unknown"})
    result["runner"] = {"name": "tools/submitted_case.py", "adapter_protocol": PROTOCOL,
                        "runner_version": RUNNER_VERSION, "python": platform.python_version(),
                        "run": run_url}

    if observed["outcome"] is None:
        comparison = "not-compared"
    else:
        comparison = "same" if observed["outcome"] == expected["outcome"] else "different"
    rule = expected.get("rule")
    rule_reported = None if rule is None or comparison == "not-compared" \
        else rule in observed["rules"]

    built_to_fail = expected["outcome"] not in AUTHORIZING
    counts = built_to_fail and state == "fail" and rule_reported is True
    record = {
        "record": "aae-submitted-case-result/1",
        "reporting_format": FORMAT_URI,
        "case": {"id": case["id"], "title": case["title"], "kind": kind, "draft": case["draft"],
                 "sha256": sha256(data), "source": case["source"], "license": case["license"]},
        "fixture": _fixture(case, data, revision, config) if built_to_fail else None,
        "result": result,
        "observed": observed,
        "comparison": {"expected_outcome": expected["outcome"], "outcome": comparison,
                       "expected_rule": rule, "rule_reported": rule_reported},
        "counts_as_control": counts,
        "reference_digest": reference_digest(),
    }
    if message:
        record["message"] = message
    return record


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("check", "run"):
        p = sub.add_parser(name)
        p.add_argument("case")
        if name == "run":
            p.add_argument("--out")
    args = parser.parse_args(argv)
    path = os.path.abspath(args.case)
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_BYTES + 1)
        directory = os.path.basename(os.path.dirname(path))
        if args.command == "check":
            check(data, directory)
            print(f"OK    {args.case}")
            return 0
        text = json.dumps(run(data, directory), indent=2) + "\n"
    except InvalidCase as exc:
        print(f"INVALID  {args.case}", file=sys.stderr)
        for problem in exc.problems:
            print(f"         {problem}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"cannot read {args.case}: {exc.strerror}", file=sys.stderr)
        return 1
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
