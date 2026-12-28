import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "hash_table_find_insert_115", tools / "hash_table_find_insert_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


NO_REHASH = lambda count, size, n: (False, 0)


class SpliceBeforeHashTest(unittest.TestCase):
    def test_malformed_old_head_hash_refuses_before_splice(self):
        m = _load()
        table = m.Table(4)
        old = m.Node(b"old", "not-an-int")
        table.head = old
        table.size = 1
        with self.assertRaises(ValueError):
            m.find_or_insert(table, b"new", 1, NO_REHASH)
        self.assertIs(table.head, old)
        self.assertEqual(table.size, 1)
        self.assertEqual(table.buckets, [None, None, None, None])
        old.hash_code = 2
        node, inserted = m.find_or_insert(table, b"new", 1, NO_REHASH)
        self.assertTrue(inserted)
        self.assertEqual(
            [n.key for n in table.nodes_in_order()], [b"new", b"old"])
        self.assertEqual(table.size, 2)

    def test_insert_then_hit(self):
        m = _load()
        table = m.Table(4)
        node, inserted = m.find_or_insert(table, b"key", 1, NO_REHASH)
        self.assertTrue(inserted)
        again, inserted = m.find_or_insert(table, b"key", 1, NO_REHASH)
        self.assertFalse(inserted)
        self.assertIs(again, node)
        self.assertEqual(table.size, 1)


if __name__ == "__main__":
    unittest.main()
