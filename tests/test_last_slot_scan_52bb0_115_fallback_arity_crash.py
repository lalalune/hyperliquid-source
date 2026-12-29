import importlib.util, os, pathlib, unittest
TOOL = "last_slot_scan_52bb0_115"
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
        calls = []
        def first(index):
            calls.append(index)
            return 0
        with self.assertRaises(ValueError):
            m.last_slot_scan(2, [(0, 0), (0, 0)], first, lambda: 1)
        self.assertEqual(calls, [])
    def test_control(self):
        result, events = m.last_slot_scan(
            2, [(0, 0), (0, 0)], lambda index: 0, lambda count: 1)
        self.assertEqual(result, 2)

if __name__ == "__main__":
    unittest.main()
