import importlib.util, os, pathlib, unittest
TOOL = "later_group_predicate_115"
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
        pred = m.LaterGroupPredicate(
            3, [(0, 8), (0, 8), (0, 8)], 1, 0, lambda index: 1)
        saved = m.MASK64
        m.MASK64 = 0
        try:
            result = pred.run()
        finally:
            m.MASK64 = saved
        self.assertEqual(result, 1)
    def test_control(self):
        pred = m.LaterGroupPredicate(
            3, [(0, 8), (0, 8), (0, 8)], 1, 0, lambda index: 1)
        self.assertEqual(pred.run(), 1)

if __name__ == "__main__":
    unittest.main()
