import importlib.util, os, pathlib, unittest
TOOL = "rmp_vec_writers_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
def _stub(name, **attrs):
    mod = types.ModuleType(name)
    for k, v in attrs.items(): setattr(mod, k, v)
    sys.modules[name] = mod
_stub('decimal_scaled_u64', Machine=object, RBX=1, RBP=2, R12=3,
      R13=4, R14=5, R15=6)
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def _mem(self, cap, length):
        mem = {}
        m.wr(mem, m.CELL, 8, m.VEC)
        m.wr(mem, m.VEC, 8, cap)
        m.wr(mem, m.VEC + 8, 8, m.HEAP)
        m.wr(mem, m.VEC + 0x10, 8, length)
        return mem
    def test_defect(self):
        mem = self._mem(4, 10)
        self.assertEqual(m.model_marker(m.Env(), mem, 0xc0, 0),
                         (m.ERR,))
        self.assertNotIn(m.HEAP + 10, mem)
    def test_control(self):
        mem = self._mem(4, 3)
        self.assertEqual(m.model_marker(m.Env(), mem, 0xc0, 0), (0,))
        self.assertEqual(mem[m.HEAP + 3], 0xc0)

if __name__ == "__main__":
    unittest.main()
