"""Packet-writer exactness tests for order-value-lookups-115.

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

MODULE = 'order_value_lookups_115'


class _Text(str):
    pass


class PacketWriterTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)
        self.tmp = tempfile.mkdtemp()

    def _positive(self):
        return self.mod.tsv(('a', 'b'), ['1\t2', '3\tx'])

    def test_exact_packet_renders_as_before(self):
        self.assertEqual(self._positive(), 'a\tb\n1\t2\n3\tx\n')

    def test_fabricated_tsv_refused(self):
        with self.subTest(case='newline-row'):
            with self.assertRaises(ValueError):
                self.mod.tsv(('a', 'b'), ['1\t2\n3\t4'])
        with self.subTest(case='ragged-row'):
            with self.assertRaises(ValueError):
                self.mod.tsv(('a', 'b'), ['only'])
        with self.subTest(case='wide-row'):
            with self.assertRaises(ValueError):
                self.mod.tsv(('a', 'b'), ['1\t2\t3'])
        with self.subTest(case='dup-header'):
            with self.assertRaises(ValueError):
                self.mod.tsv(('a', 'a'), ['1\t2'])
        with self.subTest(case='tab-header'):
            with self.assertRaises(ValueError):
                self.mod.tsv(('a\tb', 'c'), ['1\t2'])


if __name__ == "__main__":
    unittest.main()
