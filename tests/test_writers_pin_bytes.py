"""Every tool that writes a committed file names the encoding and the line ending.

Without them Python uses the platform defaults. On Windows that is cp1252 and CRLF, and a
rebuild gives other bytes than the committed ones. CI runs on Linux, where the defaults
happen to be right, so this test reads the source instead of comparing the output.

A text-mode write in tools/ or interop/ passes with encoding="utf-8" and newline="\\n", or
when it goes through write_bytes.
"""
import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

#: json.dump escapes everything outside ASCII here, so the encoding cannot change a byte.
#: The line ending is still required.
ASCII_OUTPUT = {"tools/build_vectors.py"}

#: Contributed with #33 and kept as contributed.
CONTRIBUTED = {"interop/octa-reconcile/build_fixture.py"}

SOURCES = sorted(p.relative_to(ROOT).as_posix()
                 for d in ("tools", "interop") for p in (ROOT / d).rglob("*.py"))


def _constant(node):
    return node.value if isinstance(node, ast.Constant) else None


def _writes_text(call: ast.Call) -> bool:
    """True for a call that opens or writes a file in text mode, or may do so."""
    func = call.func
    name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
    if name == "write_text":
        return True
    if name not in ("open", "fdopen"):
        return False
    # open(path, mode), io.open(path, mode) and os.fdopen(fd, mode), but Path.open(mode)
    module = isinstance(func, ast.Attribute) and getattr(func.value, "id", "") in (
        "io", "os", "codecs")
    position = 1 if isinstance(func, ast.Name) or module else 0
    given = {k.arg: k.value for k in call.keywords}
    node = given.get("mode", call.args[position] if len(call.args) > position else None)
    if node is None:
        return False
    mode = _constant(node)
    if not isinstance(mode, str):
        return True
    return "b" not in mode and any(c in mode for c in "wax+")


def unpinned_writes(source: str) -> list:
    """(line, missing arguments) for each text-mode write that leaves one to the platform."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call) and _writes_text(node):
            given = {k.arg: _constant(k.value) for k in node.keywords}
            missing = [arg for arg, want in (("encoding", "utf-8"), ("newline", "\n"))
                       if given.get(arg) != want]
            if missing:
                found.append((node.lineno, missing))
    return sorted(found)


@pytest.mark.parametrize("path", [p for p in SOURCES if p not in CONTRIBUTED])
def test_writes_name_encoding_and_newline(path):
    found = unpinned_writes((ROOT / path).read_text(encoding="utf-8"))
    if path in ASCII_OUTPUT:
        found = [(line, missing) for line, missing in found if missing != ["encoding"]]
    assert not found, "\n".join(f"{path}:{line}: {' and '.join(missing)} not pinned"
                                for line, missing in found)


@pytest.mark.parametrize("path", sorted(ASCII_OUTPUT))
def test_ascii_exemption_still_holds(path):
    assert "ensure_ascii" not in (ROOT / path).read_text(encoding="utf-8")


@pytest.mark.parametrize("source, missing", [
    ('open(p, "w")', ["encoding", "newline"]),
    ('open(p, "w", newline="\\n")', ["encoding"]),
    ('open(p, "w", encoding="utf-8")', ["newline"]),
    ('open(p, mode="a", encoding="cp1252", newline="\\n")', ["encoding"]),
    ('open(p, "r+", encoding=None, newline=None)', ["encoding", "newline"]),
    ('open(p, mode)', ["encoding", "newline"]),
    ('io.open(p, "w")', ["encoding", "newline"]),
    ('path.open("x")', ["encoding", "newline"]),
    ('(a / "b").write_text(s)', ["encoding", "newline"]),
    ('path.write_text(s, encoding="utf-8")', ["newline"]),
])
def test_finds_an_unpinned_write(source, missing):
    assert unpinned_writes(source) == [(1, missing)]


@pytest.mark.parametrize("source", [
    'open(p)', 'open(p, "rb")', 'open(p, "wb")', 'path.open()', 'path.write_bytes(b)',
    'open(p, "w", encoding="utf-8", newline="\\n")',
    'path.write_text(s, encoding="utf-8", newline="\\n")',
])
def test_accepts_reads_bytes_and_pinned_writes(source):
    assert unpinned_writes(source) == []
