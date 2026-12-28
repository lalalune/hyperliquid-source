import importlib.util, os, pathlib, unittest
TOOL = "shared_release_52490_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_zero_refcount_live_cell(self):
        cell = m.Cell(1, 0, 0); events = []
        with self.assertRaises(ValueError):
            m.release(cell, events)
        self.assertEqual((cell.refcount, events), (0, []))
    def test_control(self):
        cell = m.Cell(1, 1, 0); events = []
        self.assertEqual(m.release(cell, events), "returned")
        self.assertEqual(cell.refcount, 0)
        self.assertIn(("destructor", m.DESTRUCTOR_NONZERO, "cell+0x8"), events)
if __name__ == "__main__": unittest.main()
