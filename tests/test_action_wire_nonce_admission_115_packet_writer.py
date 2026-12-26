"""Packet-writer exactness tests for action-wire-nonce-admission-115.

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

MODULE = 'action_wire_nonce_admission_115'


class _Text(str):
    pass


class PacketWriterTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)
        self.tmp = tempfile.mkdtemp()

    def _positive(self):
        p = str(Path(self.tmp) / 'o.tsv')
        try:
            self.mod.tsv(p, ['a', 'b'], [['1', '2'], [3, 'x']])
        except Exception:
            self.mod.tsv(Path(p), ['a', 'b'], [['1', '2'], [3, 'x']])
        return Path(p).read_bytes()

    def _tsv_bad(self, hdr, rows):
        p = str(Path(self.tmp) / 'bad.tsv')
        try:
            return self.mod.tsv(p, hdr, rows)
        except (TypeError, AttributeError):
            return self.mod.tsv(Path(p), hdr, rows)

    def test_exact_packet_renders_as_before(self):
        self.assertEqual(self._positive(), b'a\tb\n1\t2\n3\tx\n')

    def test_fabricated_tsv_refused(self):
        with self.subTest(case='tab-cell'):
            with self.assertRaises(ValueError):
                self._tsv_bad(['a', 'b'], [['x\ty', '2']])
        with self.subTest(case='newline-cell'):
            with self.assertRaises(ValueError):
                self._tsv_bad(['a', 'b'], [['x\ny', '2']])
        with self.subTest(case='none-cell'):
            with self.assertRaises(ValueError):
                self._tsv_bad(['a', 'b'], [[None, '2']])
        with self.subTest(case='bool-cell'):
            with self.assertRaises(ValueError):
                self._tsv_bad(['a', 'b'], [[True, '2']])
        with self.subTest(case='float-cell'):
            with self.assertRaises(ValueError):
                self._tsv_bad(['a', 'b'], [[1.5, '2']])
        with self.subTest(case='bytes-cell'):
            with self.assertRaises(ValueError):
                self._tsv_bad(['a', 'b'], [[b'x', '2']])
        with self.subTest(case='ragged'):
            with self.assertRaises(ValueError):
                self._tsv_bad(['a', 'b'], [['only']])
        with self.subTest(case='surrogate'):
            with self.assertRaises(ValueError):
                self._tsv_bad(['a', 'b'], [['\ud800', '2']])
        with self.subTest(case='dup-header'):
            with self.assertRaises(ValueError):
                self._tsv_bad(['a', 'a'], [['1', '2']])
        with self.subTest(case='tab-header'):
            with self.assertRaises(ValueError):
                self._tsv_bad(['a\tb', 'c'], [['1', '2']])


if __name__ == "__main__":
    unittest.main()
