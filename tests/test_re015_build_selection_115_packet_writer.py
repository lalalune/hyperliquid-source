"""Packet-writer exactness tests for re015-build-selection-115.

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

MODULE = 're015_build_selection_115'


class PacketWriterTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)
        self.tmp = tempfile.mkdtemp()

    def _call(self, header, rows):
        fn = self.mod.write_tsv
        fn(Path(self.tmp), "o.tsv", header, rows)
        return (Path(self.tmp) / "o.tsv").read_bytes()

    def test_exact_packet_renders_as_before(self):
        self.assertEqual(self._call(['a', 'b'], [{'a': '1', 'b': '2'}, {'a': 3, 'b': 'x'}]), b'a\tb\n1\t2\n3\tx\n')

    def test_fabricated_tsv_refused(self):
        bad = [('tab-cell', ['a', 'b'], [{'a': 'x\ty', 'b': '2'}]), ('none-cell', ['a', 'b'], [{'a': None, 'b': '2'}]), ('bool-cell', ['a', 'b'], [{'a': True, 'b': '2'}]), ('surrogate', ['a', 'b'], [{'a': '\ud800', 'b': '2'}]), ('missing-key', ['a', 'b'], [{'a': '1', 'b': '2'}, {'a': '3'}]), ('dup-header', ['a', 'a'], [{'a': '1'}])]
        for label, header, rows in bad:
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    self._call(header, rows)


if __name__ == "__main__":
    unittest.main()
