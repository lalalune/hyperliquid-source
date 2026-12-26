"""Emit exactness tests for abci-freeze-snapshot115.

The tsv packet writer used to emit fabricated evidence as if the
reconstruction had produced it: tab/newline cells fabricating extra
TSV columns/rows, None/bool/float/bytes cells stringified, ragged
rows and duplicate/tab/empty headers written into the packet.
These tests pin the hardened behaviour sibling tools in this repo
already enforce: a well-formed packet renders byte-for-byte as
before, anything else is refused with ValueError before it can
fabricate packet records.
"""
import importlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

MODULE = 'abci_freeze_snapshot115'
FN = 'tsv'

def call(mod, tmp, payload):
    from pathlib import Path
    args = []
    for a in payload:
        if a == "PATH":
            args.append(Path(tmp) / "o.tsv")
        elif a == "OUT":
            args.append(Path(tmp))
        else:
            args.append(a)
    fn = getattr(mod, FN)
    try:
        r = fn(*args)
    except TypeError:
        args = [str(a) if isinstance(a, Path) and a.name == "o.tsv"
                else a for a in args]
        r = fn(*args)
    if isinstance(r, (bytes, str, tuple, list)):
        return r
    files = {}
    for root, ds, fs in os.walk(tmp):
        for f in fs:
            files[f] = open(os.path.join(root, f), "rb").read()
    return files if files else r


class EmitExactTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)

    def test_exact_packet_renders_as_before(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(call(self.mod, tmp, (['a', 'b'], [['1', '2'], [3, 'x']])), 'a\tb\n1\t2\n3\tx\n')

    def test_fabricated_emit_refused(self):
        bad = [('tab-cell', (['a', 'b'], [['x\ty', '2']])), ('newline-cell', (['a', 'b'], [['x\ny', '2']])), ('none-cell', (['a', 'b'], [[None, '2']])), ('bool-cell', (['a', 'b'], [[True, '2']])), ('float-cell', (['a', 'b'], [[1.5, '2']])), ('bytes-cell', (['a', 'b'], [[b'x', '2']])), ('ragged-row', (['a', 'b'], [['only']])), ('surrogate-cell', (['a', 'b'], [['\ud800', '2']])), ('duplicate-header', (['a', 'a'], [['1', '2']])), ('tab-header', (['a\tb', 'c'], [['1', '2']])), ('empty-header-cell', (['', 'b'], [['1', '2']]))]
        for label, payload in bad:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    with self.assertRaises(ValueError):
                        call(self.mod, tmp, payload)


if __name__ == "__main__":
    unittest.main()
