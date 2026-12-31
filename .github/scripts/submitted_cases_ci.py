#!/usr/bin/env python3
"""Runs submitted cases from open pull requests and publishes one record per case.

    collect <dir> [--pr N]   read submissions/<id>/case.json of open pull requests as bytes
    run <dir>                run each collected case with tools/submitted_case.py
    publish <dir>            one comment per case, one commit status per pull request

Workflows on pull requests from forks wait for a maintainer's approval, so this one runs
from the default branch (.github/workflows/submitted-cases.yml). It never checks out a pull
request. The case files arrive as blobs through the API and are parsed as JSON, nothing
else in the pull request is read. `run` holds no write permission, and `publish` puts text
from a case only inside a code block.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
CASE_PATH = re.compile(r"submissions/([a-z0-9][a-z0-9-]{2,63})/case\.json")
MAX_CASES_PER_PR = 10
MAX_CASES_PER_RUN = 40
MAX_COMMENT = 65000
BOT = "github-actions[bot]"
STATUS_CONTEXT = "submitted-cases"
STATES = ("pass", "fail", "inconclusive", "not-exercised")


def gh(path: str, *args: str, body: dict | None = None):
    cmd = ["gh", "api", path, *args]
    if body is not None:
        cmd += ["--input", "-"]
    out = subprocess.run(cmd, check=True, capture_output=True, text=True,
                         input=None if body is None else json.dumps(body)).stdout
    return json.loads(out) if out.strip() else None


def pages(path: str) -> list:
    out, page = [], 1
    while True:
        got = gh(f"{path}{'&' if '?' in path else '?'}per_page=100&page={page}")
        out.extend(got)
        if len(got) < 100:
            return out
        page += 1


def _tool():
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import submitted_case
    return submitted_case


def _write(path: str, value) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(value, fh, indent=2)


def _read(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def marker(case_id: str, case_sha: str, reference: str) -> str:
    """Names one result: this case file against this reference. A result is posted once."""
    return f"<!-- submitted-case {case_id} {case_sha} {reference} -->"


def case_files(files: list) -> list:
    """(id, blob sha) of the case files a pull request adds or changes."""
    out = []
    for entry in files:
        match = CASE_PATH.fullmatch(entry["filename"])
        if match and entry["status"] != "removed":
            out.append((match.group(1), entry["sha"]))
    return sorted(out)


def collect(repo: str, out: str, only_pr: int | None) -> int:
    reference = _tool().reference_digest()
    pulls = [gh(f"repos/{repo}/pulls/{only_pr}")] if only_pr else pages(
        f"repos/{repo}/pulls?state=open")
    index, total = [], 0
    for pull in pulls:
        if pull["state"] != "open":
            continue
        number = pull["number"]
        found = case_files(pages(f"repos/{repo}/pulls/{number}/files"))
        if not found:
            continue
        posted = "\n".join(c["body"] or "" for c in
                           pages(f"repos/{repo}/issues/{number}/comments")
                           if c["user"]["login"] == BOT)
        cases = []
        for case_id, blob in found[:MAX_CASES_PER_PR]:
            if total >= MAX_CASES_PER_RUN:
                break
            data = base64.b64decode(gh(f"repos/{repo}/git/blobs/{blob}")["content"])
            digest = hashlib.sha256(data).hexdigest()
            if marker(case_id, digest, reference) in posted:
                continue
            name = f"{number}-{case_id}"
            os.makedirs(os.path.join(out, "cases"), exist_ok=True)
            with open(os.path.join(out, "cases", name), "wb") as fh:
                fh.write(data)
            cases.append({"id": case_id, "sha256": digest, "name": name})
            total += 1
        if cases:
            index.append({"pr": number, "head": pull["head"]["sha"], "cases": cases,
                          "over_limit": max(0, len(found) - MAX_CASES_PER_PR)})
    _write(os.path.join(out, "index.json"), index)
    print(f"{total} case(s) to run in {len(index)} pull request(s)")
    return total


def run_all(out: str, run_url: str | None) -> None:
    tool = _tool()
    for pull in _read(os.path.join(out, "index.json")):
        for case in pull["cases"]:
            with open(os.path.join(out, "cases", case["name"]), "rb") as fh:
                data = fh.read()
            try:
                answer = {"record": tool.run(data, case["id"], run_url)}
                print(f"#{pull['pr']} {case['id']}: {answer['record']['result']['state']}")
            except tool.InvalidCase as exc:
                answer = {"problems": exc.problems[:20]}
                print(f"#{pull['pr']} {case['id']}: not a valid case")
            answer["reference_digest"] = tool.reference_digest()
            _write(os.path.join(out, "results", case["name"] + ".json"), answer)


def _block(text: str) -> str:
    """A code block the text cannot leave: it holds no backtick."""
    return "```json\n" + text.replace("`", "\\u0060") + "\n```"


def comment(case: dict, answer: dict, run_url: str | None) -> str:
    head = marker(case["id"], case["sha256"], answer["reference_digest"])
    run_line = f"\n\nRun: {run_url}" if run_url else ""
    if "problems" in answer:
        return (f"{head}\n**Submitted case `{case['id']}`: not run.** The file is not a valid "
                f"case. A new commit is checked again.\n\n"
                + _block(json.dumps(answer["problems"], indent=2)) + run_line)
    record = answer["record"]
    state = record["result"]["state"]
    if state not in STATES:
        raise ValueError("unknown state")
    if state == "not-exercised":
        line = "out of scope, not run. The reason is in the record."
    elif state == "inconclusive":
        line = "the reference verifier did not answer."
    else:
        same = record["comparison"]["outcome"] == "same"
        line = (f"the reference returns `{record['observed']['outcome']}`, the submission "
                f"expects `{record['comparison']['expected_outcome']}`"
                + (". Same outcome." if same else ". Different outcome."))
    body = f"{head}\n**Submitted case `{case['id']}`:** {line}\n\n"
    full = body + _block(json.dumps(record, indent=2)) + run_line
    if len(full) <= MAX_COMMENT:
        return full
    slim = json.loads(json.dumps(record))
    if slim.get("fixture"):
        slim["fixture"]["input"] = {"omitted": "too long for a comment, complete in the artifact"}
    return body + _block(json.dumps(slim, indent=2))[:MAX_COMMENT - len(body)] + run_line


def publish(repo: str, out: str, run_url: str | None) -> None:
    for pull in _read(os.path.join(out, "index.json")):
        invalid = 0
        for case in pull["cases"]:
            answer = _read(os.path.join(out, "results", case["name"] + ".json"))
            invalid += "problems" in answer
            gh(f"repos/{repo}/issues/{pull['pr']}/comments",
               body={"body": comment(case, answer, run_url)})
        ran = len(pull["cases"]) - invalid
        text = f"{ran} case(s) answered, {invalid} not valid"
        if pull["over_limit"]:
            text += f", {pull['over_limit']} over the limit of {MAX_CASES_PER_PR}"
        gh(f"repos/{repo}/statuses/{pull['head']}",
           body={"state": "failure" if invalid else "success", "context": STATUS_CONTEXT,
                 "description": text, **({"target_url": run_url} if run_url else {})})


def main(argv) -> int:
    command, out = argv[1], argv[2]
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    run_url = os.environ.get("RUN_URL") or None
    if command == "collect":
        only = int(argv[4]) if len(argv) > 4 and argv[3] == "--pr" and argv[4] else None
        total = collect(repo, out, only)
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
                fh.write(f"cases={total}\n")
    elif command == "run":
        run_all(out, run_url)
    elif command == "publish":
        publish(repo, out, run_url)
    else:
        print(f"unknown command {command}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
