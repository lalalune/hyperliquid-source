import importlib.util, os, pathlib, unittest
TOOL = "twin_entry_sum_getters_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        with self.assertRaises(ValueError):
            m.getter_a([{"f10": -1, "e50": 0}])
    def test_control(self):
        self.assertEqual(m.getter_a([{"f10": 0, "e50": 0}]), 62)
        self.assertEqual(m.getter_b([{"f10": 0, "e50": 5}]), 5)

if __name__ == "__main__":
    unittest.main()
