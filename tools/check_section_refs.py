#!/usr/bin/env python3
"""Check that every section_ref cites the draft revision pinned in README.md.

README.md carries exactly one line of this form, and it is the only place the pinned
revision is set:

    **Pinned draft revision:** [draft-kroehl-agentic-trust-aae-NN](...), published YYYY-MM-DD

For every vector file the check fails when a section_ref

  - names another revision of the draft, spelled out or as a bare "-NN",
  - names no revision of the draft at all (except under NOT_AAE, whose vectors cite
    other sources), or
  - cites a section number that the pinned revision does not have.

It does not check that the cited section is the right one for the case; that takes a
reader. Exit status 0 if every file passes, 1 otherwise.

    python3 tools/check_section_refs.py [--root DIR] [--list]

Standard library only.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))

DRAFT = "draft-kroehl-agentic-trust-aae"
PIN = re.compile(r"^\*\*Pinned draft revision:\*\* \[" + DRAFT + r"-(\d\d)\]\([^)\s]+\), "
                 r"published (\d{4}-\d\d-\d\d)\b", re.M)

VECTOR_GLOBS = ("vectors/*.json", "vectors/*/*.json", "interop/*/*vectors/*.json")
#: Vectors that test no section of the AAE draft and cite their own sources.
NOT_AAE = ("interop/octa-reconcile/",)

#: Section numbers per revision, from the table of contents of the published text. Pinning
#: a new revision needs its list here.
SECTIONS = {
    "03": """1 1.1 1.2 2 2.1 2.2 2.2.1 2.2.2 2.2.3 2.3 2.4 2.5 2.5.1 2.5.2 2.5.3 3 4 5 5.1 5.2
             6 6.1 6.2 6.3 6.4 7 7.1 7.2 7.3 7.4 7.5 7.6 7.7 7.8 7.9 8 9 10 11 11.1 11.2
             12 12.1 12.2""".split(),
}


def pinned(root: str) -> tuple:
    with open(os.path.join(root, "README.md"), encoding="utf-8") as fh:
        pins = PIN.findall(fh.read())
    if len(pins) != 1:
        raise SystemExit(f"README.md must pin the draft revision exactly once, found {len(pins)}")
    if pins[0][0] not in SECTIONS:
        raise SystemExit(f"no section list for -{pins[0][0]} in tools/check_section_refs.py")
    return pins[0]


def section_refs(node) -> list:
    """Every section_ref string in a vector, at any depth, the top-level one first."""
    out = []
    if isinstance(node, dict):
        if "section_ref" in node:
            out.append(node["section_ref"])
        for key, value in node.items():
            if key != "section_ref":
                out += section_refs(value)
    elif isinstance(node, list):
        for value in node:
            out += section_refs(value)
    return out


def problems(ref, rev: str, needs_revision: bool) -> list:
    if not isinstance(ref, str):
        return ["section_ref is not a string"]
    out = []
    named = re.findall(re.escape(DRAFT) + r"(?:-(\d\d))?(?!\d)", ref)
    bare = re.findall(r"(?<![\w-])-(\d\d)(?!\d)", ref)
    for other in sorted({r for r in named + bare if r != rev}):
        out.append(f"cites -{other}, README pins -{rev}" if other else "cites the draft without a revision")
    if needs_revision and not named:
        out.append(f"does not name {DRAFT}-{rev}")
    # A clause that names another draft cites that draft's sections.
    own = [c for c in ref.split(";") if DRAFT in c or "draft-" not in c]
    for clause in own:
        for number in re.findall(r"(?:§|\bSections? )(\d+(?:\.\d+)*)", clause):
            if number not in SECTIONS[rev]:
                out.append(f"cites section {number}, which -{rev} does not have")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", default=ROOT, help="the vector repository (default: this one)")
    ap.add_argument("--list", action="store_true", help="also print every file with its section_ref")
    args = ap.parse_args(argv)

    rev, published = pinned(args.root)
    files = sorted({p for g in VECTOR_GLOBS for p in glob.glob(os.path.join(args.root, g))})
    if not files:
        raise SystemExit(f"no vectors found under {args.root}")
    failed = citing = 0
    for path in files:
        name = os.path.relpath(path, args.root).replace(os.sep, "/")
        with open(path, encoding="utf-8") as fh:
            refs = section_refs(json.load(fh))
        other_source = name.startswith(NOT_AAE)
        found = [] if refs else ["has no section_ref"]
        for i, ref in enumerate(refs):
            found += problems(ref, rev, needs_revision=i == 0 and not other_source)
        if args.list:
            print(f"{name}\t{refs[0] if refs else ''}")
        if found:
            failed += 1
            print(f"FAIL  {name}: " + "; ".join(found))
        elif not other_source:
            citing += 1
    print(f"pinned: {DRAFT}-{rev}, published {published}")
    print(f"{citing} of {len(files)} vector files cite -{rev}, "
          f"{len(files) - citing - failed} cite no AAE section, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
