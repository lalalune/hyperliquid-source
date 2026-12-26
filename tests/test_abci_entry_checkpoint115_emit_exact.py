"""Emit exactness tests for abci-entry-checkpoint115.

The as_tsv packet writer used to emit fabricated evidence as if the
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

MODULE = 'abci_entry_checkpoint115'
FN = 'as_tsv'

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
            self.assertEqual(call(self.mod, tmp, ([{'a': '1', 'b': '2'}, {'a': 3, 'b': 'x'}],)), 'a\tb\n1\t2\n3\tx\n')

    def test_fabricated_emit_refused(self):
        bad = [('tab-cell', ([{'a': 'x\ty', 'b': '2'}],)), ('newline-cell', ([{'a': 'x\ny', 'b': '2'}],)), ('none-cell', ([{'a': None, 'b': '2'}],)), ('bool-cell', ([{'a': True, 'b': '2'}],)), ('float-cell', ([{'a': 1.5, 'b': '2'}],)), ('bytes-cell', ([{'a': b'x', 'b': '2'}],)), ('surrogate-cell', ([{'a': '\ud800', 'b': '2'}],)), ('tab-header', ([{'a\tb': '1', 'c': '2'}],)), ('empty-header-cell', ([{'': '1', 'b': '2'}],)), ('missing-cell', ([{'a': '1', 'b': '2'}, {'a': '1'}],))]
        for label, payload in bad:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    with self.assertRaises(ValueError):
                        call(self.mod, tmp, payload)


if __name__ == "__main__":
    unittest.main()
