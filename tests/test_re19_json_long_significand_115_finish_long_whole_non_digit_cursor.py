import importlib.util, os, pathlib, unittest
TOOL = "re19_json_long_significand_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
def _stub(name, **attrs):
    mod = types.ModuleType(name)
    for k, v in attrs.items(): setattr(mod, k, v)
    sys.modules[name] = mod
_stub('tools')
_stub('tools.re19_json_number_tail_115', DEFAULT=None, finish_model=lambda *a, **k: (0, 0))
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        with self.assertRaises(ValueError):
            m.finish_long_whole(b'e5', 0, 123, True, {})
    def test_control(self):
        self.assertEqual(m.finish_long_whole(b'1e5', 0, 123, True, {}),
                         m.ExponentHandoff(123, 1, True, 1))

if __name__ == "__main__":
    unittest.main()
