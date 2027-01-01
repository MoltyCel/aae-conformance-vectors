#!/usr/bin/env python3
"""Render VERDICT-VOCABULARIES.md from verdict-vocabularies.json in the same folder.

    python3 render.py           write the page
    python3 render.py --check   exit 1 if the page differs

Standard library only.
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "verdict-vocabularies.json")
PAGE = os.path.join(HERE, "VERDICT-VOCABULARIES.md")
EMPTY = "not evidenced"

EFFECT = {
    "no_obstacle": "no obstacle",
    "blocked": "blocked",
    "conditional": "conditional",
    "already_performed": "already performed",
    "not_applicable": "–",
}

INTRO = """\
# Verdict and state values, side by side

**Draft for discussion, 1 January 2027**

MolTrust wrote this draft and is the author of one of its columns (AAE). MolTrust is not the
maintainer of this table. Anyone may take it over, change it and publish their own version,
under the [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0). The sources keep
their own licenses, which are listed below.

The authors of the other columns have not reviewed them. Each author decides how their
vocabulary is described and whether it is included.

Several groups on the W3C agent lists publish checkers for delegated authority and
approvals, and each checker has its own result values. This page lists those values and
shows, for {rows} situations, which value each group's published material assigns.

The page is informative. The authors have not agreed on it as a mapping, and it does not
rank the vocabularies. Columns, sources and value sections are ordered by the surname of the
author, and alphabetically where an author has several. Where two authors are named, the
first one counts; the reporting format is placed under its editor.

The folder can be copied as a whole. [`render.py`](render.py) writes this page from
[`verdict-vocabularies.json`](verdict-vocabularies.json), whose format is defined in
[`verdict-vocabularies-schema.json`](verdict-vocabularies-schema.json), and
[`test_verdict_vocabularies.py`](test_verdict_vocabularies.py) checks the JSON against the
schema and recomputes the comparison columns.

## How to read the table

- A row is a situation. A cell shows the value, the published case it comes from, and the
  reason code or rule that the material reports beside it. For UIBC it shows the name of the
  vector.
- A cell names representative cases. Where fitting cases have different values, each value is
  shown. The one exception is described with the APS values below.
- Most cells quote the published expectation of a case. "(run)" marks the published result
  of a run, "(reading)" a reading that its author stated in a list message.
- "{empty}" means that no case for the situation was found in the pinned material. The
  vocabulary may still have a value for it. Cases that fit only in part are left out.
- The cases in one row are similar, and they are not identical inputs. Each checker
  receives a different record and answers its own question; the questions are listed with
  the values below.
- No checker was run for this page. The values were read from the pinned files.
- The UIBC pack is a zip archive, so its links download the archive. The case ids are in
  `vectors.json`, and the definitions are in `check.py`.
"""

CONSEQUENCE = """\
## Consequence for the action, and where values separate or merge

"Same consequence" compares what the values in a row mean for the checked action. *No
obstacle* means that this check does not stand in the way; other checks may still. *Blocked*
means that the action does not proceed on this value, whether it is refused, held or waiting
for a person. *Conditional* means that a named condition is outstanding. *Already performed*
means that the action happened before the check.

The three columns after "Compared with" compare the row with one related row, for every vocabulary that has a
case in both. They show which vocabularies give the two situations different values, which
use one value and differ only in the reason code, and which use one value without a separate
reason. "Partly" marks a vocabulary whose cases in the two rows share some values.
"""

LIMITS = """\
## What this page does not cover

- The table shows the state of the pins above. Later revisions may change values.
- {missing} of {total} cells have no published case. An empty cell is no finding about the
  vocabulary.
- The effect of a value is marked *stated* where the material describes it and *derived*
  where it is our reading. All UIBC effects and the AAE effects of ACCEPT, REJECT, PERMIT
  and DENY are derived.
- The AAE column covers release v1.12.0. Vectors 27 and 28 report that the reference
  verifier does not evaluate grants (`grants_not_evaluated`), so they have no row. The
  composition vectors in `interop/psea` report one value per stage of a combined check and
  are left out. The parser fixtures in
  `integer-encoding-v1` also use `accept` and `refuse` for raw input; these are not verdicts
  on an authorization and are left out.
- TraceGuard fixture AX-01 uses two tokens for one decision, one after the other, and is not
  in a row.
- Checkers for stored records and memory restore, such as the `restore-v1` fixtures that
  Yasha Khandelwal posted with the values `verified` and `rejected`
  ([message](https://lists.w3.org/Archives/Public/public-agent-conformance/2026Dec/0192.html)),
  are outside this table.
"""


def esc(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def url(ref: dict, sources: dict) -> str:
    source = sources[ref["source"]]
    if source["kind"] == "repository":
        return f"{source['url']}{ref['path']}#L{ref['line']}"
    return source["url"]


def where(ref: dict, sources: dict) -> str:
    """Link text for a definition: file and line, or the archive message."""
    source = sources[ref["source"]]
    if source["kind"] == "message":
        return f"[{source['pin']}]({source['url']})"
    name = ref["path"].rsplit("/", 1)[-1]
    return f"[{name}, line {ref['line']}]({url(ref, sources)})"


def entry(e: dict, sources: dict) -> str:
    out = f"`{e['value']}`"
    if "axes" in e:
        out += " (" + ", ".join(f"{k} `{v}`" for k, v in e["axes"].items()) + ")"
    out += f" [{e['case']}]({url(e['ref'], sources)})"
    if "detail" in e:
        out += f": {e['detail']}"
    if e["basis"] == "reading":
        out += f" (reading, {e['by']})"
    elif e["basis"] == "run":
        out += " (run)"
    return esc(out)


def table(head: list, rows: list) -> list:
    return ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)] + \
           ["| " + " | ".join(r) + " |" for r in rows] + [""]


def render(doc: dict) -> str:
    sources = {s["id"]: s for s in doc["sources"]}
    vocs = {v["id"]: v for v in doc["vocabularies"]}
    cols = [v for v in doc["vocabularies"] if v["column"]]
    label = lambda i: vocs[i]["label"]  # noqa: E731
    total = len(doc["rows"]) * len(cols)
    missing = sum(not r["cells"][c["id"]] for r in doc["rows"] for c in cols)
    out = [INTRO.format(rows=len(doc["rows"]), empty=EMPTY)]

    out += ["## Sources", "",
            "The hash is the SHA-256 of the downloaded archive or page. Archives and pages are generated",
            "by their hosts, so a later download can have another hash; the pin identifies the content.", ""]
    out += table(["Source", "Author", "Pin", "Retrieved (UTC)", "SHA-256", "License"], [
        [f"[{esc(s['title'])}]({s['url']})", esc(s["author"]), f"`{s['pin']}`", s["retrieved_at"], f"`{s['sha256']}`",
         esc(s["license"] + (f". {s['license_note']}" if "license_note" in s else ""))] for s in doc["sources"]])

    out += ["State of the sources on 1 January 2027:", ""]
    out += [f"- {s['title']}: {s['later']}" for s in doc["sources"] if "later" in s] + [""]

    out += ["## Table", ""]
    out += table(["Situation"] + [c["label"] for c in cols], [
        [f"**{r['id']}** {esc(r['situation'])}"] +
        ["<br>".join(entry(e, sources) for e in r["cells"][c["id"]]) or EMPTY for c in cols]
        for r in doc["rows"]])

    out += [CONSEQUENCE]
    rows = []
    for r in doc["rows"]:
        same, effects, sep = r["consequence"]["same"], r["consequence"]["effects"], r["separation"]
        if same is None:
            cons = f"only one column has a case ({EFFECT[next(iter(effects))]})"
        elif same:
            cons = f"yes: {EFFECT[next(iter(effects))]}"
        else:
            cons = "no: " + "; ".join(f"{EFFECT[k]} ({', '.join(map(label, v))})" for k, v in effects.items())
        merged = list(map(label, sep["same_value"])) + [f"{label(i)} (partly)" for i in sep["mixed"]]
        rows.append([r["id"], cons, sep["compared_with"], ", ".join(map(label, sep["separated"])) or "–",
                     ", ".join(map(label, sep["separated_by_reason_only"])) or "–", ", ".join(merged) or "–",
                     esc(r.get("note", ""))])
    out += table(["Row", "Same consequence", "Compared with", "Different value", "Same value, different reason", "Same value", "Note"], rows)

    out += ["## The values", ""]
    for v in doc["vocabularies"]:
        out += [f"### {v['label']}: {v['title']}", "", f"Author: {v['authors']}. Question: {v['question']}", "", v["note"], ""]
        if v["precedence"]:
            out += ["Precedence if several apply: " + " > ".join(f"`{p}`" for p in v["precedence"]) + ".", ""]
        out += table(["Value", "Kind", "Meaning, in our words", "Effect on the action", "Source"], [
            [f"`{x['value']}`", esc(x["layer"]), esc(x["meaning"]),
             EFFECT[x["effect"]] + (f" ({x['effect_basis']})" if x["effect"] != "not_applicable" else ""),
             where(x["ref"], sources)] for x in v["values"]])
    out.append(LIMITS.format(missing=missing, total=total))
    return "\n".join(out)


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    with open(DATA, encoding="utf-8") as fh:
        text = render(json.load(fh))
    if args == ["--check"]:
        with open(PAGE, encoding="utf-8") as fh:
            same = fh.read() == text
        print("VERDICT-VOCABULARIES.md matches the JSON" if same else
              "VERDICT-VOCABULARIES.md differs; run render.py")
        return 0 if same else 1
    if args:
        print(__doc__)
        return 2
    with open(PAGE, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
