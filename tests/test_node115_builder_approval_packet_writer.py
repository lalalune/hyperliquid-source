"""Packet-writer exactness tests for node115-builder-approval.

The packet writer(s) used to emit fabricated evidence as if the
reconstruction had produced it: tab/newline/None/bool/float/bytes/ragged/surrogate cells and duplicate headers were stringified into the TSV packet instead of being refused. These tests pin the
hardened behaviour sibling tools in this repo already enforce:
exact plain-text/int TSV cells under a unique named header (exact
JSON evidence for json_bytes) render byte-for-byte as before,
anything else is refused with ValueError.
"""
import importlib
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

MODULE = 'node115_builder_approval'


class _Text(str):
    pass


class PacketWriterTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)
        self.tmp = tempfile.mkdtemp()

    def _positive(self):
        return self.mod.tsv([['a', 'b'], ['1', '2'], [3, 'x']])

    def test_exact_packet_renders_as_before(self):
        self.assertEqual(self._positive(), b'a\tb\n1\t2\n3\tx\n')

    def test_fabricated_tsv_refused(self):
        with self.subTest(case='tab-cell'):
            with self.assertRaises(ValueError):
                self.mod.tsv([['a', 'b'], ['x\ty', '2']])
        with self.subTest(case='none-cell'):
            with self.assertRaises(ValueError):
                self.mod.tsv([['a', 'b'], [None, '2']])
        with self.subTest(case='bool-cell'):
            with self.assertRaises(ValueError):
                self.mod.tsv([['a', 'b'], [True, '2']])
        with self.subTest(case='ragged'):
            with self.assertRaises(ValueError):
                self.mod.tsv([['a', 'b'], ['only']])
        with self.subTest(case='surrogate'):
            with self.assertRaises(ValueError):
                self.mod.tsv([['a', 'b'], ['\ud800', '2']])


if __name__ == "__main__":
    unittest.main()
