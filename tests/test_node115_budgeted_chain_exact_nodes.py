"""Exact node-map/pointer controls for the budgeted chain model.

The walk dereferences a qword pointer in rsi, reads the u16 flag
at [rsi+0x2ca] and, only when the flag is clear and budget remains,
loads the qword link at [rsi+0x2d0]. The modelled node map, start
pointer, node records and link must spell exactly that: a list map
is indexed by position, a dict subclass can lie through
__getitem__, and bool/float spellings alias small pointer keys.
"""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
path = ROOT / 'tools/node115_budgeted_chain.py'
spec = importlib.util.spec_from_file_location('budgeted_chain', path)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

NODES = {10: (0, 20), 20: (0, 30), 30: (1, 30), 1: (1, 1)}


class ExactNodeControls(unittest.TestCase):
    def test_normal_walk_unchanged(self):
        self.assertEqual(m.model(NODES, 10, 3), (0, 30, 1, 0))
        self.assertEqual(m.model(NODES, 10, 0), (1, 10, 0, 0))

    def test_pointers_read_at_qword_width(self):
        self.assertEqual(m.model(NODES, (1 << 64) + 10, 3), (0, 30, 1, 0))
        nodes = {10: (0, (1 << 64) + 20), 20: (1, 20)}
        self.assertEqual(m.model(nodes, 10, 5), (0, 20, 4, 0))

    def test_node_map_must_be_exact_dict(self):
        class Lying(dict):
            def __getitem__(self, key):
                return (1, key)

        for bad in ([(1, 0)], Lying(NODES), 'nodes', None):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(ValueError):
                    m.model(bad, 10, 5)

    def test_start_must_be_exact_pointer(self):
        class SubInt(int):
            pass

        for bad in (True, 10.0, SubInt(10), '10', None):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(ValueError):
                    m.model(NODES, bad, 5)

    def test_record_must_be_exact_pair(self):
        for bad in ([1, 20], (1,), (1, 20, 30), 'ab', None):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(ValueError):
                    m.model({10: bad}, 10, 5)

    def test_link_must_be_exact_pointer_when_loaded(self):
        class SubInt(int):
            pass

        for bad in (True, 20.0, SubInt(20), '20', None):
            nodes = {10: (0, bad), 1: (1, 1), 20: (1, 20)}
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(ValueError):
                    m.model(nodes, 10, 5)

    def test_link_unread_when_walk_stops(self):
        # Flag set or budget exhausted: [rsi+0x2d0] is never loaded.
        self.assertEqual(m.model({10: (1, 'x')}, 10, 5), (0, 10, 5, 0))
        self.assertEqual(m.model({10: (0, 'x')}, 10, 0), (1, 10, 0, 0))


if __name__ == '__main__':
    unittest.main()
