"""Emit exactness tests for re010-cancel-routing-115.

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

MODULE = 're010_cancel_routing_115'

def call(mod, tmp, payload):
    header, rows = payload
    p = Path(tmp) / "o.tsv"
    mod.emit_tsv(p, header, rows)
    return {"o.tsv": p.read_bytes()}




class EmitExactTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)

    def test_exact_packet_renders_as_before(self):
        mod = self.mod
        POS = (['a','b'],[['1','2'],[3,'x']])
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(call(mod, tmp, POS), {'o.tsv': b'a\tb\n1\t2\n3\tx\n'})

    def test_fabricated_emit_refused(self):
        mod = self.mod
        POS = (['a','b'],[['1','2'],[3,'x']])
        bad = [('tab-cell',(['a','b'],[['x\ty','2']])),('newline-cell',(['a','b'],[['x\ny','2']])),('none-cell',(['a','b'],[[None,'2']])),('bool-cell',(['a','b'],[[True,'2']])),('float-cell',(['a','b'],[[1.5,'2']])),('bytes-cell',(['a','b'],[[b'x','2']])),('ragged',(['a','b'],[['only']])),('surrogate',(['a','b'],[['\ud800','2']])),('dup-header',(['a','a'],[['1','2']])),('tab-header',(['a\tb','c'],[['1','2']]))]
        for label, payload in bad:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    with self.assertRaises(ValueError):
                        call(mod, tmp, payload)


if __name__ == "__main__":
    unittest.main()
