import importlib.util, os, pathlib, unittest
TOOL = "downward_group_scan_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def _groups():
    return [{"pointers": []}, {"pointers": []},
            {"pointers": [{"size_field": 10}]}]


class T(unittest.TestCase):
    def test_rebound_mask64(self):
        orig = m._MASK64
        m._MASK64 = 0
        try:
            scan = m.downward_scan(2, _groups(), [0, 5])
            leaf = m.leaf_sum(_groups()[2])
            index = m.index_leaf([5], 0)
        finally:
            m._MASK64 = orig
        self.assertEqual(scan, 2)
        self.assertEqual(leaf, 10)
        self.assertEqual(index, 5)

    def test_well_formed_control(self):
        self.assertEqual(m.downward_scan(2, _groups(), [0, 5]), 2)
        self.assertEqual(m.leaf_sum(_groups()[2]), 10)
        self.assertEqual(m.index_leaf([5], 0), 5)
