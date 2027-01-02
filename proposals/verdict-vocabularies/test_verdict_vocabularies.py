"""verdict-vocabularies.json: valid, consistent in itself, and rendered.

    pip install jsonschema pytest
    python3 -m pytest test_verdict_vocabularies.py

The cells point at pinned files of their authors and are checked for form only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import os
import re

import pytest
from jsonschema import Draft202012Validator

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("render", os.path.join(HERE, "render.py"))
rvv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rvv)


def load(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as fh:
        return json.load(fh)


DOC = load("verdict-vocabularies.json")
SCHEMA = load("verdict-vocabularies-schema.json")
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


def test_the_page_is_rendered_from_the_document():
    with open(rvv.PAGE, encoding="utf-8") as fh:
        page = fh.read()
    assert page == rvv.render(DOC)
    empty = sum(not es for r in DOC["rows"] for es in r["cells"].values())
    assert len(re.findall(rf"\| {rvv.EMPTY}(?= \|)", page)) == empty
