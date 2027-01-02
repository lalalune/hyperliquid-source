"""Tests for strict-utf8-encoding in research/work-items/RE-001-node115-role-cache-freshness/info-api-role-writeback/replay.py.

5 text I/O site(s) relied on the locale-preferred encoding instead
of pinning UTF-8, so the same file could be read/written as cp1252 (or
another locale codec) on a differently configured machine, mangling or
rejecting non-ASCII text. The fix pins encoding="utf-8". Source is
checked by AST so module-level setup is not run.
"""
import ast
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'research/work-items/RE-001-node115-role-cache-freshness/info-api-role-writeback/replay.py'
SITES = 5

def _unpinned(src):
    out = []
    for n in ast.walk(ast.parse(src)):
        if not isinstance(n, ast.Call):
            continue
        if any(k.arg is None for k in n.keywords):
            continue
        if "encoding" in {k.arg for k in n.keywords}:
            continue
        f = n.func
        if isinstance(f, ast.Attribute) and f.attr in ("read_text", "write_text"):
            if f.attr == "read_text" and len(n.args) >= 1:
                continue
            if f.attr == "write_text" and len(n.args) >= 2:
                continue
            out.append((n.lineno, f.attr))
        elif isinstance(f, ast.Name) and f.id == "open":
            if len(n.args) >= 4:
                continue
            if len(n.args) >= 2:
                m = n.args[1]
                if not (isinstance(m, ast.Constant) and isinstance(m.value, str)):
                    continue
                if "b" in m.value:
                    continue
            out.append((n.lineno, "open"))
    return out

class StrictUtf8EncodingTest(unittest.TestCase):
    def test_no_unpinned_text_io_remains(self):
        self.assertEqual(_unpinned(TOOL.read_text(encoding="utf-8")), [])

    def test_utf8_roundtrip_positive_control(self):
        text = "caf\u00e9 \u2014 \u65e5\u672c\u8a9e\n"
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "x.txt"
            p.write_text(text, encoding="utf-8")
            self.assertEqual(p.read_bytes(), text.encode("utf-8"))
            self.assertEqual(p.read_text(encoding="utf-8"), text)
            with open(p, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), text)

if __name__ == "__main__":
    unittest.main()
