"""Tests for the strict-utf8-encoding consolidation in research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/linked-field-text/replay.py.

Path.read_text()/write_text() without an encoding argument use the
locale-preferred encoding, so the same evidence text decodes or is
written differently (or crashes) depending on the machine locale.
The tool now pins encoding="utf-8" at every such site. The tool
source is checked by AST so the test does not execute the tool's
module-level verifier setup; the behaviour controls use the same
stdlib construction.
"""
import ast
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/linked-field-text/replay.py'


class StrictUtf8EncodingTest(unittest.TestCase):
    def test_every_text_io_site_pins_encoding(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        calls = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr in ("read_text", "write_text"):
                calls.append(node)
        self.assertEqual(len(calls), 1)
        utf8 = 0
        for node in calls:
            kw = {k.arg: k.value for k in node.keywords}
            pos = 1 if node.func.attr == "read_text" else 2
            if "encoding" in kw:
                value = kw["encoding"]
            elif len(node.args) >= pos:
                value = node.args[pos - 1]
            else:
                self.fail(f"{node.func.attr} at line {node.lineno} omits encoding")
            if isinstance(value, ast.Constant) and value.value == "utf-8":
                utf8 += 1
        self.assertGreaterEqual(utf8, 1)

    def test_positive_controls_ascii_and_utf8_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "evidence.tsv"
            p.write_text("plain ascii\t42\n", encoding="utf-8")
            self.assertEqual(p.read_bytes(), b"plain ascii\t42\n")
            self.assertEqual(p.read_text(encoding="utf-8"), "plain ascii\t42\n")
            text = "caf\u00e9 \u2014 \u2713 \u4e2d\u6587\n"
            p.write_text(text, encoding="utf-8")
            self.assertEqual(p.read_bytes(), text.encode("utf-8"))
            self.assertEqual(p.read_text(encoding="utf-8"), text)

    def test_locale_encoding_would_not_roundtrip(self):
        # A legacy locale encoding cannot even represent this evidence
        # text; pinning utf-8 removes the locale from the result.
        text = "caf\u00e9 \u2014 \u2713\n"
        with self.assertRaises(UnicodeEncodeError):
            text.encode("cp1252")
        self.assertEqual(text.encode("utf-8").decode("utf-8"), text)


if __name__ == "__main__":
    unittest.main()
