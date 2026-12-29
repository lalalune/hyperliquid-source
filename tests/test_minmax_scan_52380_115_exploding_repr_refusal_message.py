import importlib.util, os, pathlib, unittest
TOOL = "minmax_scan_52380_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class _Boom:
    def __repr__(self): raise RuntimeError("boom-repr")

class T(unittest.TestCase):
    def test_defect(self):
        with self.assertRaises(ValueError):
            m.scan_list({}, _Boom())
    def test_control(self):
        nodes = {"r": {"next": "a"},
                 "a": {"next": "r", "flag": 0, "a": 3, "b": 7}}
        self.assertEqual(m.scan_list(nodes, "r"), (7, 7))

if __name__ == "__main__":
    unittest.main()
