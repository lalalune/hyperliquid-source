import importlib.util, os, pathlib, unittest
TOOL = "histogram_stats_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
from pathlib import Path as _P
def _stub(name, **attrs):
    mod = types.ModuleType(name)
    for k, v in attrs.items(): setattr(mod, k, v)
    sys.modules[name] = mod
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        h = m.Histogram()
        del h.count
        with self.assertRaises(ValueError):
            h.is_empty()
    def test_control(self):
        h = m.Histogram()
        self.assertTrue(h.is_empty())
        h.add(5)
        self.assertFalse(h.is_empty())

if __name__ == "__main__":
    unittest.main()
