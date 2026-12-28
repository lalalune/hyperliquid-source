import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "bitmap_node_callers_115", tools / "bitmap_node_callers_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ResetSelfAliasTest(unittest.TestCase):
    def test_reset_onto_same_node_refuses(self):
        m = _load()
        for ptr in (0x1000, "node-a"):
            with self.subTest(ptr=ptr):
                with self.assertRaises(ValueError):
                    m.reset_helper(ptr, ptr)

    def test_distinct_reset_control(self):
        m = _load()
        self.assertEqual(
            m.reset_helper(0x1000, 0x2000),
            [("store", 0x2000), ("dtor", 0x1000),
             ("delete_sized", 0x1000, m.NODE_SIZE)])
        self.assertEqual(m.reset_helper(None, 0x2000),
                         [("store", 0x2000)])


if __name__ == "__main__":
    unittest.main()
