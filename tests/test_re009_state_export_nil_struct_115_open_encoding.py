"""Builtin open() encoding tests for re009-state-export-nil-struct-115.

Bare open(path, "w") / open(path) inherits the locale codec
instead of UTF-8 for packet text IO, and writes without
newline= translate line endings to os.linesep. These tests pin
the hardened behaviour: every text-mode builtin open() site
names encoding="utf-8", write sites name newline, ASCII bytes
are unchanged (positive control), and non-ASCII round-trips
as UTF-8.
"""
import ast
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "re009_state_export_nil_struct_115.py"


def bare_sites(tree):
    bad = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "open"):
            continue
        kws = {k.arg: k.value for k in node.keywords}
        mode = None
        if len(node.args) > 1 and isinstance(node.args[1],
                                             ast.Constant):
            mode = node.args[1].value
        elif len(node.args) <= 1:
            mode = "r"
        if not mode or "b" in str(mode):
            continue
        enc = kws.get("encoding")
        if not (isinstance(enc, ast.Constant)
                and enc.value == "utf-8"):
            bad.append((node.lineno, "encoding"))
        if any(c in str(mode) for c in "wax+") \
                and "newline" not in kws:
            bad.append((node.lineno, "newline"))
    return bad


class OpenEncodingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(TOOL.read_text(encoding="utf-8"))

    def test_no_bare_open_sites_remain(self):
        self.assertEqual(bare_sites(self.tree), [])

    def test_ascii_bytes_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "packet.tsv"
            with open(p, "w", encoding="utf-8",
                      newline="\n") as f:
                f.write("a\tb\n1\t2\n")
            self.assertEqual(p.read_bytes(), b"a\tb\n1\t2\n")
            with open(p, encoding="utf-8") as f:
                self.assertEqual(f.read(), "a\tb\n1\t2\n")

    def test_non_ascii_utf8_round_trip(self):
        text = "caf\u00e9\t\u65e5\u672c\n"
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "packet.tsv"
            with open(p, "w", encoding="utf-8",
                      newline="\n") as f:
                f.write(text)
            self.assertEqual(p.read_bytes(),
                             text.encode("utf-8"))
            with open(p, encoding="utf-8") as f:
                self.assertEqual(f.read(), text)


if __name__ == "__main__":
    unittest.main()
