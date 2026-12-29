import importlib.util, os, pathlib, unittest
TOOL = "introsort_loop_4a3f0_115"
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
        pairs = [(i, 0) for i in range(20, 0, -1)]
        saved = m.MASK
        m.MASK = 0
        try:
            out = m.introsort_loop(list(pairs), 10)
        finally:
            m.MASK = saved
        self.assertEqual(sorted(out), sorted(pairs))
    def test_control(self):
        pairs = [(i, 0) for i in range(20, 0, -1)]
        out = m.introsort_loop(list(pairs), 10)
        self.assertEqual(sorted(out), sorted(pairs))

if __name__ == "__main__":
    unittest.main()
