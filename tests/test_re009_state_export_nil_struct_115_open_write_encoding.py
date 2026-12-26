"""Open-write-encoding tests for re009-state-export-nil-struct-115.

open(path, "w") without encoding= writes with the process
locale codec instead of UTF-8: under LC_ALL=C it raises
UnicodeEncodeError on non-ASCII text, under a cp1252 locale
it writes non-UTF-8 bytes. These tests pin the hardened
behaviour: every text write names encoding="utf-8", and
non-ASCII text round-trips as UTF-8 bytes (positive
control).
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
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        if not (isinstance(f, ast.Name) and f.id == "open"):
            continue
        kws = {k.arg: k.value for k in node.keywords if k.arg}
        mode = None
        if len(node.args) >= 2 and isinstance(node.args[1],
                                              ast.Constant):
            mode = node.args[1].value
        elif isinstance(kws.get("mode"), ast.Constant):
            mode = kws["mode"].value
        if mode != "w":
            continue
        enc = kws.get("encoding")
        if not (isinstance(enc, ast.Constant)
                and enc.value in ("utf-8", "utf8")):
            bad.append(node.lineno)
    return bad


class OpenWriteEncodingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(TOOL.read_text(encoding="utf-8"))

    def test_no_bare_open_write_sites_remain(self):
        self.assertEqual(bare_sites(self.tree), [])

    def test_non_ascii_text_writes_utf8_bytes(self):
        text = "caf" + chr(0xe9) + chr(10)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "out.txt"
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(text)
            self.assertEqual(p.read_bytes(),
                             text.encode("utf-8"))


if __name__ == "__main__":
    unittest.main()
