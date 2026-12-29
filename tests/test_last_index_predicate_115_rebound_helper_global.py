import importlib.util, os, pathlib, unittest
TOOL = "last_index_predicate_115"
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
        saved = m._u32
        m._u32 = lambda value: 0
        try:
            result = m.last_index_predicate(1, 1, 0, 99)
        finally:
            m._u32 = saved
        self.assertEqual(result, 0)
    def test_control(self):
        self.assertEqual(m.last_index_predicate(1, 1, 0, 2), 1)
        self.assertEqual(m.last_index_predicate(1, 1, 0, 99), 0)

if __name__ == "__main__":
    unittest.main()
