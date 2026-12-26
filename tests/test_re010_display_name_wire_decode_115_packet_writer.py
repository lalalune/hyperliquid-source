"""Packet-writer exactness tests for re010-display-name-wire-decode-115.

The write_tsv packet writer used to emit fabricated evidence as if
the reconstruction had produced it: tab/newline/None/bool/float/
bytes/ragged/surrogate cells and duplicate headers were
stringified into the TSV packet instead of being refused. These
tests pin the hardened behaviour sibling tools in this repo already
enforce: exact plain-text/int TSV cells under a unique named header
render byte-for-byte as before, anything else is refused with
ValueError.
"""
import importlib
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

MODULE = 're010_display_name_wire_decode_115'


class PacketWriterTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)
        self.tmp = tempfile.mkdtemp()

    def _call(self, header, rows):
        fn = self.mod.write_tsv
        p = Path(self.tmp) / "o.tsv"
        try:
            fn(p, header, rows)
        except (TypeError, AttributeError):
            fn(str(p), header, rows)
        return p.read_bytes()

    def test_exact_packet_renders_as_before(self):
        self.assertEqual(self._call(['a', 'b'], [['1', '2'], [3, 'x']]), b'a\tb\n1\t2\n3\tx\n')

    def test_fabricated_tsv_refused(self):
        bad = [('tab-cell', ['a', 'b'], [['x\ty', '2']]), ('newline-cell', ['a', 'b'], [['x\ny', '2']]), ('none-cell', ['a', 'b'], [[None, '2']]), ('bool-cell', ['a', 'b'], [[True, '2']]), ('float-cell', ['a', 'b'], [[1.5, '2']]), ('bytes-cell', ['a', 'b'], [[b'x', '2']]), ('ragged', ['a', 'b'], [['only']]), ('surrogate', ['a', 'b'], [['\ud800', '2']]), ('dup-header', ['a', 'a'], [['1', '2']]), ('tab-header', ['a\tb', 'c'], [['1', '2']])]
        for label, header, rows in bad:
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    self._call(header, rows)


if __name__ == "__main__":
    unittest.main()
