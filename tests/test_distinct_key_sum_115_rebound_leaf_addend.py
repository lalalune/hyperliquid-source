import importlib.util, os, pathlib, unittest
TOOL = "distinct_key_sum_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def _walk():
    nodes = {1: {"next": 2, "entries": []},
             2: {"next": 1, "entries": [{"obj": 10}, {"obj": 11}]}}
    objects = {10: {"key": 7, "field10": 10},
               11: {"key": 7, "field10": 100}}
    return m.distinct_key_sum(1, nodes, objects)


class T(unittest.TestCase):
    def test_rebound_leaf_addend(self):
        orig = m.LEAF_ADDEND
        m.LEAF_ADDEND = 0
        try:
            leaf = m.value_of({"field10": 10})
            total = _walk()
        finally:
            m.LEAF_ADDEND = orig
        self.assertEqual(leaf, 72)
        self.assertEqual(total, 72)

    def test_well_formed_control(self):
        self.assertEqual(m.value_of({"field10": 10}), 72)
        self.assertEqual(_walk(), 72)
