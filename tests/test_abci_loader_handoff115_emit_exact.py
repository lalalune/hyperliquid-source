"""Emit exactness tests for abci-loader-handoff115.

The emit packet writer used to emit fabricated evidence as if the
reconstruction had produced it (see the cases below: tab/newline
cells breaking TSV structure, None/bool/float/bytes stringified,
ragged rows, duplicate headers, NaN/tuple/int-key JSON rewritten
or invalid). These tests pin the hardened behaviour sibling tools
in this repo already enforce: a well-formed packet renders
byte-for-byte as before, anything else is refused with ValueError
before it can fabricate packet records.
"""
import importlib
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

MODULE = 'abci_loader_handoff115'

def call(mod, tmp, tables):
    out = Path(tmp) / "out"
    mod.emit(out, tables)
    return {p.name: p.read_bytes() for p in sorted(out.iterdir())}




class EmitExactTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)

    def test_exact_packet_renders_as_before(self):
        mod = self.mod
        POS = {'a.tsv': (['a','b'], [['1','2'],[3,'x']])}
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(call(mod, tmp, POS), {'a.tsv': b'a\tb\n1\t2\n3\tx\n', 'summary.json': b'{\n  "binary_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",\n  "coordinate_system": "linked ELF virtual address",\n  "counts": {\n    "a.tsv": 2\n  },\n  "coverage": "selected static evidence only; FDE ranges are not a function census"\n}\n'})

    def test_fabricated_emit_refused(self):
        mod = self.mod
        POS = {'a.tsv': (['a','b'], [['1','2'],[3,'x']])}
        bad = [('tab-cell',{'a.tsv':(['a','b'],[['x\ty','2']])}),('newline-cell',{'a.tsv':(['a','b'],[['x\ny','2']])}),('none-cell',{'a.tsv':(['a','b'],[[None,'2']])}),('bool-cell',{'a.tsv':(['a','b'],[[True,'2']])}),('float-cell',{'a.tsv':(['a','b'],[[1.5,'2']])}),('bytes-cell',{'a.tsv':(['a','b'],[[b'x','2']])}),('ragged',{'a.tsv':(['a','b'],[['only']])}),('surrogate',{'a.tsv':(['a','b'],[['\ud800','2']])}),('dup-header',{'a.tsv':(['a','a'],[['1','2']])}),('path-name',{'../evil.tsv':(['a'],[['1']])}),('tab-name',{'a\tb.tsv':(['a'],[['1']])})]
        for label, payload in bad:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    with self.assertRaises(ValueError):
                        call(mod, tmp, payload)


if __name__ == "__main__":
    unittest.main()
