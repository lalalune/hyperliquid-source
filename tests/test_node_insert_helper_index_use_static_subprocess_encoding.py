"""Subprocess-encoding tests for node-insert-helper-index-use-static.

subprocess text mode without encoding= decodes child output
with the process locale codec instead of UTF-8: under
LC_ALL=C it raises UnicodeDecodeError on non-ASCII UTF-8
output, under a cp1252 locale it silently mangles it. These
tests pin the hardened behaviour: every subprocess text-mode
call names encoding="utf-8", and non-ASCII UTF-8 child output
decodes byte-identically (positive control).
"""
import ast
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node_insert_helper_index_use_static.py"
FUNCS = ("run", "Popen", "check_output", "check_call", "call")
RECEIVERS = ("subprocess", "sp")


def bare_sites(tree):
    bad = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        if not (isinstance(f, ast.Attribute) and f.attr in FUNCS
                and isinstance(f.value, ast.Name)
                and f.value.id in RECEIVERS):
            continue
        kws = {k.arg: k.value for k in node.keywords if k.arg}
        text = kws.get("text", kws.get("universal_newlines"))
        if not (isinstance(text, ast.Constant) and text.value is True):
            continue
        enc = kws.get("encoding")
        if not (isinstance(enc, ast.Constant)
                and enc.value in ("utf-8", "utf8")):
            bad.append((node.lineno, f.attr))
    return bad


class SubprocessEncodingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(TOOL.read_text(encoding="utf-8"))

    def test_no_bare_subprocess_text_sites_remain(self):
        self.assertEqual(bare_sites(self.tree), [])

    def test_utf8_child_output_decodes_identically(self):
        # child writes UTF-8 bytes for cafe-acute + newline
        code = ("import sys;"
                "sys.stdout.buffer.write("
                "bytes([99, 97, 102, 195, 169, 10]))")
        out = subprocess.check_output(
            [sys.executable, "-c", code],
            text=True, encoding="utf-8")
        self.assertEqual(out, "caf" + chr(0xe9) + chr(10))


if __name__ == "__main__":
    unittest.main()
