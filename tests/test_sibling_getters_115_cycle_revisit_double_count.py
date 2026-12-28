import importlib.util, os, pathlib, unittest
TOOL = "sibling_getters_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_cycle_double_counts(self):
        calls = []
        nodes = {1: {"payload": 10, "next": 1}}
        with self.assertRaises(ValueError):
            m.list_sum({"first": 1}, nodes, lambda p: calls.append(p) or p)
        self.assertEqual(calls, [10])
    def test_control(self):
        nodes = {1: {"payload": 10, "next": 2}, 2: {"payload": 20, "next": "HEADER"}}
        self.assertEqual(m.list_sum({"first": 1}, nodes, lambda p: p), 30)
if __name__ == "__main__": unittest.main()
