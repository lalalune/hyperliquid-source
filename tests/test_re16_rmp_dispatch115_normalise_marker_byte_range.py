import importlib.util, os, pathlib, unittest
TOOL = "re16_rmp_dispatch115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
def _stub(name, **attrs):
    mod = types.ModuleType(name)
    for k, v in attrs.items(): setattr(mod, k, v)
    sys.modules[name] = mod
_stub('re16_state_materialize115', STACK_TOP=0x100000, SHA256='x', decode=lambda code, va: None)
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        with self.assertRaises(ValueError):
            m.normalise(256)
        with self.assertRaises(ValueError):
            m.normalise(-1)
    def test_control(self):
        self.assertEqual(m.normalise(0x83), (0x80, 3))
        self.assertEqual(m.normalise(0xFF), (0xE0, 0xFF))

if __name__ == "__main__":
    unittest.main()
