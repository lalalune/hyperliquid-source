"""Packet-writer exactness tests for re21-blake-poststate115.

The packet writer(s) used to emit fabricated evidence as if the
reconstruction had produced it: tab/newline/None/bool/float/bytes/ragged/surrogate cells and duplicate headers were stringified into the TSV packet instead of being refused; json_bytes likewise rewrote tuple/int-key/NaN/surrogate values. These tests pin the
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

MODULE = 're21_blake_poststate115'


class _Text(str):
    pass


class PacketWriterTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)
        self.tmp = tempfile.mkdtemp()

    def _positive(self):
        return self.mod.tsv([{'a': '1', 'b': '2'}, {'a': 3, 'b': 'x'}], ['a', 'b'])

    def test_exact_packet_renders_as_before(self):
        self.assertEqual(self._positive(), b'a\tb\n1\t2\n3\tx\n')

    def test_fabricated_tsv_refused(self):
        with self.subTest(case='tab-cell'):
            with self.assertRaises(ValueError):
                self.mod.tsv([{'a': 'x\ty', 'b': '2'}], ['a', 'b'])
        with self.subTest(case='none-cell'):
            with self.assertRaises(ValueError):
                self.mod.tsv([{'a': None, 'b': '2'}], ['a', 'b'])
        with self.subTest(case='bool-cell'):
            with self.assertRaises(ValueError):
                self.mod.tsv([{'a': True, 'b': '2'}], ['a', 'b'])
        with self.subTest(case='missing-key'):
            with self.assertRaises(ValueError):
                self.mod.tsv([{'a': '1', 'b': '2'}, {'a': '3'}], ['a', 'b'])
        with self.subTest(case='surrogate'):
            with self.assertRaises(ValueError):
                self.mod.tsv([{'a': '\ud800', 'b': '2'}], ['a', 'b'])
        with self.subTest(case='dup-header'):
            with self.assertRaises(ValueError):
                self.mod.tsv([{'a': '1'}], ['a', 'a'])

    def test_exact_json_renders_as_before(self):
        shared = {'n': -2}
        self.assertEqual(
            self.mod.json_bytes(
                {'b': [1, True, None, 'x', 1.5], 'a': shared}),
            b'{\n  "a": {\n    "n": -2\n  },\n  "b": [\n    1,\n    true,\n    null,\n    "x",\n    1.5\n  ]\n}\n')

    def test_fabricated_json_refused(self):
        for bad in ({'a': (1, 2)}, {1: 'x'},
                    {'a': float('nan')}, {'a': float('inf')},
                    {'a': '\ud800'}, {'\ud800': 1},
                    {'a': b'x'}, {'a': _Text('x')}, (1, 2)):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(ValueError):
                    self.mod.json_bytes(bad)

    def test_cyclic_json_refused(self):
        value = {'a': []}
        value['a'].append(value)
        with self.assertRaises(ValueError):
            self.mod.json_bytes(value)


if __name__ == "__main__":
    unittest.main()
