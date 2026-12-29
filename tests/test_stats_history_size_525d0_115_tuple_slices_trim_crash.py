import importlib.util, os, pathlib, unittest
TOOL = "stats_history_size_525d0_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        h = m.History([m.Slice([m.Entry(True)])])
        h.slices = tuple(h.slices)
        lines = m.trim_history(h, 0)
        self.assertEqual(len(lines), 2)
        self.assertEqual(h.slices, [])
    def test_control(self):
        h = m.History([m.Slice([m.Entry(True)])])
        lines = m.trim_history(h, 0)
        self.assertEqual(len(lines), 2)
        self.assertEqual(h.slices, [])

if __name__ == "__main__":
    unittest.main()
