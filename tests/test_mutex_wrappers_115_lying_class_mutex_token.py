import importlib.util, os, pathlib, unittest
TOOL = "mutex_wrappers_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class _FakeInt:
    @property
    def __class__(self): return int

class T(unittest.TestCase):
    def test_defect(self):
        self.assertEqual(m.lock(_FakeInt(), 0), ("ok", []))
    def test_control(self):
        self.assertEqual(m.lock(object(), 0), ("ok", []))
        with self.assertRaises(ValueError):
            m.lock(None, 0)

if __name__ == "__main__":
    unittest.main()
