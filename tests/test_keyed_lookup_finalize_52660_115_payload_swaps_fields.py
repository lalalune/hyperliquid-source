import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "keyed_lookup_finalize_52660_115", tools / "keyed_lookup_finalize_52660_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PayloadSwapsFieldsTest(unittest.TestCase):
    def test_matched_field_lands_in_current_record(self):
        m = _load()

        class Hooks(m.RecordingHooks):
            def payload(self, node, candidate):
                node.fields = {}

        node = m.Node(m.Key(m.TreeNode(10)))
        self.assertEqual(m.finalize_6c680(node, 5, 20, Hooks()), 1)
        self.assertEqual(node.fields, {8: 10, 96: 1})

    def test_no_swap_unchanged(self):
        m = _load()
        node = m.Node(m.Key(m.TreeNode(10)))
        self.assertEqual(
            m.finalize_6c680(node, 5, 20, m.RecordingHooks()), 1)
        self.assertEqual(node.fields, {8: 10, 96: 1})


if __name__ == "__main__":
    unittest.main()
