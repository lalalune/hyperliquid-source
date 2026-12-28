import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "list_tree_teardown_115", tools / "list_tree_teardown_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PartialDeletesHiddenTest(unittest.TestCase):
    def test_malformed_sibling_refuses_before_any_delete(self):
        m = _load()
        deletes = []
        nodes = {0x10: {"next": 0x20, "child": 0},
                 0x20: {"next": 0, "child": 0, "extra": 1}}
        with self.assertRaises(ValueError):
            m.destroy_list(0x10, nodes, _active=set(), _deleted=set(), _deletes=deletes)
        self.assertEqual(deletes, [])

    def test_valid_tree_control(self):
        m = _load()
        nodes = {0x10: {"next": 0x20, "child": 0},
                 0x20: {"next": 0, "child": 0}}
        self.assertEqual(m.destroy_list(0x10, nodes),
                         [(0x10, 0x30), (0x20, 0x30)])


if __name__ == "__main__":
    unittest.main()
