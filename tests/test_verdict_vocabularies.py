"""docs/verdict-vocabularies.json: valid, consistent with this repository, and rendered.

The AAE cells are compared with the vectors and fixtures in this checkout. The cells of the
other vocabularies point at pinned files outside the repository and are checked for form only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import os
import re

import pytest
from jsonschema import Draft202012Validator

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
_spec = importlib.util.spec_from_file_location(
    "render_verdict_vocabularies", os.path.join(ROOT, "tools", "render_verdict_vocabularies.py"))
rvv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rvv)


def load(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        return json.load(fh)


DOC = load("docs/verdict-vocabularies.json")
SCHEMA = load("schema/verdict-vocabularies-schema.json")
VOCS = {v["id"]: v for v in DOC["vocabularies"]}
COLUMNS = [v["id"] for v in DOC["vocabularies"] if v["column"]]
ROWS = {r["id"]: r for r in DOC["rows"]}
SOURCES = {s["id"]: s for s in DOC["sources"]}
ENTRIES = [(r["id"], c, e) for r in DOC["rows"] for c, es in r["cells"].items() for e in es]


def schema_errors(doc):
    return [e.message for e in Draft202012Validator(SCHEMA).iter_errors(doc)]


def test_the_document_matches_its_schema():
    Draft202012Validator.check_schema(SCHEMA)
    assert schema_errors(DOC) == []


@pytest.mark.parametrize("break_it", [
    lambda d: d["sources"][0].pop("license"),
    lambda d: d["sources"][0].update(sha256="abc"),
    lambda d: d["vocabularies"][0]["values"][0].pop("ref"),
    lambda d: d["rows"][0]["cells"]["aae"][0].pop("case"),
    lambda d: d["rows"][0]["cells"]["aae"][0].update(basis="estimated"),
    lambda d: d["rows"][0]["cells"]["ab-reading"][0].pop("by"),
    lambda d: d["rows"][0]["cells"]["aae"][0]["ref"].pop("line"),
])
def test_the_schema_rejects_a_broken_document(break_it):
    doc = copy.deepcopy(DOC)
    break_it(doc)
    assert schema_errors(doc)


def test_ids_are_unique_and_every_source_is_used():
    assert len(SOURCES) == len(DOC["sources"])
    assert len(VOCS) == len(DOC["vocabularies"])
    assert len(ROWS) == len(DOC["rows"])
    used = {e["ref"]["source"] for _, _, e in ENTRIES}
    used |= {v["ref"]["source"] for voc in DOC["vocabularies"] for v in voc["values"]}
    assert used == set(SOURCES)


def test_every_reference_names_a_line_unless_it_is_a_message():
    refs = [e["ref"] for _, _, e in ENTRIES] + [v["ref"] for voc in DOC["vocabularies"] for v in voc["values"]]
    for ref in refs:
        assert ("line" in ref) == (SOURCES[ref["source"]]["kind"] != "message"), ref


def test_every_row_has_every_column_and_at_least_one_case():
    for row in DOC["rows"]:
        assert list(row["cells"]) == COLUMNS, row["id"]
        assert any(row["cells"].values()), row["id"]


def test_every_value_in_a_cell_is_defined():
    for rid, col, e in ENTRIES:
        values = [v["value"] for v in VOCS[col]["values"]]
        for value in [e["value"], *e.get("axes", {}).values()]:
            assert value in values, (rid, col, value)
    for voc in DOC["vocabularies"]:
        assert set(voc["precedence"] or []) <= {v["value"] for v in voc["values"]}, voc["id"]


def expected_in_repository(e):
    """(value, detail) of an AAE cell, read from the referenced file in this checkout."""
    data = load(e["ref"]["path"])
    if "cases" in data:
        case = e["case"].rsplit(" ", 1)[1]
        exp = next(c for c in data["cases"] if c["id"] == case)["expected"]
    else:
        exp = data["expected"]
    if "result" in exp:
        reason = exp.get("rejection_reason")
        return exp["result"], f"step {exp['verification_step']}" + (f", {reason}" if reason else "")
    if "status" in exp:
        return exp["status"], exp["reason_contains"]
    failed = [t for t in exp.get("trace", []) if t["result"] == "FAIL"]
    detail = exp.get("reason_contains")
    if not detail and failed:
        detail = " ".join(filter(None, (failed[0]["predicate"], failed[0].get("field"), "fails")))
    return exp["verdict"], detail


AAE = [(rid, e) for rid, col, e in ENTRIES if col == "aae"]


@pytest.mark.parametrize("rid, e", AAE, ids=[f"{rid}-{e['case']}" for rid, e in AAE])
def test_an_aae_cell_equals_the_vector(rid, e):
    assert (e["value"], e.get("detail")) == expected_in_repository(e)


def effects_of(row):
    effects = {}
    for col, es in row["cells"].items():
        for e in es:
            effect = next(v["effect"] for v in VOCS[col]["values"] if v["value"] == e["value"])
            effects.setdefault(effect, set()).add(col)
    return effects


def test_the_consequence_is_what_the_values_give():
    for row in DOC["rows"]:
        effects = effects_of(row)
        assert "not_applicable" not in effects, row["id"]
        assert {k: set(v) for k, v in row["consequence"]["effects"].items()} == effects, row["id"]
        filled = sum(bool(es) for es in row["cells"].values())
        assert row["consequence"]["same"] == (len(effects) == 1 if filled > 1 else None), row["id"]


def test_the_separation_is_what_the_cells_give():
    def values(es):
        return {(e["value"], tuple(sorted(e.get("axes", {}).items()))) for e in es}

    for row in DOC["rows"]:
        sep = row["separation"]
        assert sep["compared_with"] != row["id"]
        got = {"separated": [], "separated_by_reason_only": [], "same_value": [], "mixed": []}
        for col in COLUMNS:
            a, b = row["cells"][col], ROWS[sep["compared_with"]]["cells"][col]
            if not a or not b:
                continue
            if not values(a) & values(b):
                kind = "separated"
            elif values(a) != values(b):
                kind = "mixed"
            else:
                reasons = [{e.get("detail") for e in es} for es in (a, b)]
                split = None not in reasons[0] | reasons[1] and not reasons[0] & reasons[1]
                kind = "separated_by_reason_only" if split else "same_value"
            got[kind].append(col)
        assert {k: sep[k] for k in got} == got, row["id"]


def test_the_page_names_the_later_state_of_a_source():
    page = rvv.render(DOC)
    later = [s["later"] for s in DOC["sources"] if "later" in s]
    assert later
    for text in later:
        assert text in page


def test_the_page_is_rendered_from_the_document():
    with open(rvv.PAGE, encoding="utf-8") as fh:
        page = fh.read()
    assert page == rvv.render(DOC)
    empty = sum(not es for r in DOC["rows"] for es in r["cells"].values())
    assert len(re.findall(rf"\| {rvv.EMPTY}(?= \|)", page)) == empty
