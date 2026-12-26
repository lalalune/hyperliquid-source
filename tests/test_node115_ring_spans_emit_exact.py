"""Emit exactness tests for node115-ring-spans.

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

MODULE = 'node115_ring_spans'

def call(mod, tmp, record):
    packet = Path(tmp) / "packet"; packet.mkdir(parents=True, exist_ok=True)
    (packet / "README.md").write_text("# packet\n")
    (packet / "verify.py").write_text("# verify\n")
    mod.PACKET = packet
    out = Path(tmp) / "out"
    mod.emit(out, record)
    return {p.name: p.read_bytes() for p in sorted(out.iterdir())}




class EmitExactTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)

    def test_exact_packet_renders_as_before(self):
        mod = self.mod
        POS = {'b':[1,True,None,'x'],'a':{'n':-2}}
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(call(mod, tmp, POS), {'MANIFEST.sha256': b'661d8b05e8fecf84ed06863f4550bc7373bf5f58e6163780e19f5e63cf06b850  README.md\n94a2e42b7f85b0aeef420c8ff35b2b8a5ed48d8eea9c2241464e3a239de10d6b  records.json\n5f47a2362935bf4f3c4fd0d6c660b26b6e7e70481b028e44c29eebcec869dc6b  verify.py\n', 'README.md': b'# packet\n', 'records.json': b'{\n  "a": {\n    "n": -2\n  },\n  "b": [\n    1,\n    true,\n    null,\n    "x"\n  ]\n}\n', 'verify.py': b'# verify\n'})

    def test_fabricated_emit_refused(self):
        mod = self.mod
        POS = {'b':[1,True,None,'x'],'a':{'n':-2}}
        bad = [('nan',{'a':float('nan')}),('inf',{'a':float('inf')}),('tuple',{'a':(1,2)}),('int-key',{1:'x'}),('bytes',{'a':b'x'}),('surrogate',{'a':'\ud800'})]
        for label, payload in bad:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    with self.assertRaises(ValueError):
                        call(mod, tmp, payload)


if __name__ == "__main__":
    unittest.main()
