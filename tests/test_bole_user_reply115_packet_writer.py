"""Nested packet-writer exactness tests for bole-user-reply115.

The render-local tsv(name, header, rows) writer used to emit
fabricated evidence as if the reconstruction had produced it:
tab/newline/None/bool/float/bytes/ragged/surrogate cells and
duplicate headers were stringified into the TSV packet instead of
being refused. These tests pin the hardened behaviour sibling tools
in this repo already enforce: exact plain-text/int TSV cells under a
unique named header render byte-for-byte as before, anything else is
refused with ValueError before any output is produced. The nested
writer is extracted from the shipped source and exercised directly,
since render() needs a full analysis result.
"""
import ast
import importlib
import inspect
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

MODULE = 'bole_user_reply115'


class NestedPacketWriterTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)
        self.tmp = tempfile.mkdtemp()
        src = Path(inspect.getsourcefile(self.mod)).read_text()
        tree = ast.parse(src)
        outer = next(n for n in tree.body
                     if isinstance(n, ast.FunctionDef)
                     and n.name in ("render", "write_outputs"))
        nested = next(c for c in outer.body
                      if isinstance(c, ast.FunctionDef)
                      and c.name == "tsv")
        self.nargs = len(nested.args.args)
        ns = {"files": {}, "out": Path(self.tmp)}
        ns.update({k: getattr(self.mod, k) for k in dir(self.mod)
                    if k.startswith("_exact_packet")})
        if hasattr(self.mod, "tsv_text"):
            ns["tsv_text"] = self.mod.tsv_text
        seg = textwrap.dedent(ast.get_source_segment(src, nested))
        self.key_rows = "result[rows]" in seg
        ns["result"] = {}
        exec(compile(seg, "<nested-tsv>", "exec"), ns)
        self.tsv, self.files, self.ns = ns["tsv"], ns["files"], ns

    def _call(self, name, header, rows, preamble="# note\n"):
        if self.key_rows:
            self.ns["result"] = {"rows": rows}
            return self.tsv(name, header, "rows")
        if self.nargs > 3:
            return self.tsv(name, header, rows, preamble)
        return self.tsv(name, header, rows)

    def _output(self):
        if self.files:
            return self.files["o.tsv"]
        return (Path(self.tmp) / "o.tsv").read_text()

    def test_exact_packet_renders_as_before(self):
        self._call("o.tsv", ("a", "b"), [["1", "2"], [3, "x"]])
        self.assertEqual(self._output(), '# note\na\tb\n1\t2\n3\tx\n')

    def test_fabricated_tsv_refused(self):
        bad = [
            ("tab-cell", ("o.tsv", ("a", "b"), [["x\ty", "2"]])),
            ("newline-cell", ("o.tsv", ("a", "b"), [["x\ny", "2"]])),
            ("none-cell", ("o.tsv", ("a", "b"), [[None, "2"]])),
            ("bool-cell", ("o.tsv", ("a", "b"), [[True, "2"]])),
            ("float-cell", ("o.tsv", ("a", "b"), [[1.5, "2"]])),
            ("bytes-cell", ("o.tsv", ("a", "b"), [[b"x", "2"]])),
            ("ragged", ("o.tsv", ("a", "b"), [["only"]])),
            ("surrogate", ("o.tsv", ("a", "b"), [["\ud800", "2"]])),
            ("dup-header", ("o.tsv", ("a", "a"), [["1", "2"]])),
            ("tab-header", ("o.tsv", ("a\tb", "c"), [["1", "2"]])),
            ("tab-name", ("o\t.tsv", ("a", "b"), [["1", "2"]])),
        ]
        for label, args in bad:
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    self._call(*args)
                self.assertEqual(self.files, {})
                self.assertFalse((Path(self.tmp) / "o.tsv").exists())

    def test_fabricated_preamble_refused(self):
        for bad in ("# no newline", "# sur\ud800\n", None, b"# x\n"):
            with self.subTest(preamble=repr(bad)):
                with self.assertRaises(ValueError):
                    self.tsv("o.tsv", ("a", "b"), [["1", "2"]], bad)
                self.assertEqual(self.files, {})


if __name__ == "__main__":
    unittest.main()
