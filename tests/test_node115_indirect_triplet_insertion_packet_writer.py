"""Packet-writer exactness tests for node115-indirect-triplet-insertion.

The packet writer(s) used to emit fabricated evidence as if the
reconstruction had produced it: tuple/int-key/NaN/surrogate values were rewritten into invalid JSON instead of being refused. These tests pin the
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

MODULE = 'node115_indirect_triplet_insertion'


class _Text(str):
    pass


class PacketWriterTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)
        self.tmp = tempfile.mkdtemp()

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
