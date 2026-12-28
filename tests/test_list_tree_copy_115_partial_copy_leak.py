import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "list_tree_copy_115", tools / "list_tree_copy_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _nodes(tail_b):
    return {0x10: {"w0": 1, "tail": b"A" * 16, "next": 0x20, "child": 0},
            0x20: {"w0": 2, "tail": tail_b, "next": 0, "child": 0}}


class PartialCopyLeakTest(unittest.TestCase):
    def test_malformed_sibling_reports_teardown_deletes(self):
        m = _load()
        allocs = []
        def alloc():
            a = 0x1000 + 0x30 * len(allocs)
            allocs.append(a)
            return a
        with self.assertRaises(ValueError) as ctx:
            m.copy_list(0x10, _nodes(b"short"), 0, alloc)
        self.assertEqual(allocs, [0x1000])
        self.assertEqual(getattr(ctx.exception, "deletes", None),
                         [(0x1000, 0x30)])

    def test_valid_copy_control(self):
        m = _load()
        allocs = []
        def alloc():
            a = 0x1000 + 0x30 * len(allocs)
            allocs.append(a)
            return a
        head, copies = m.copy_list(0x10, _nodes(b"B" * 16), 0, alloc)
        self.assertEqual(head, 0x1000)
        self.assertEqual(sorted(copies), [0x1000, 0x1030])


if __name__ == "__main__":
    unittest.main()
