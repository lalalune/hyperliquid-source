import importlib.util, os, pathlib, unittest
TOOL = "test_node115_blst_field_ops_shift_count0_zext"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
class _Cpu:
    def __init__(self, code, mem):
        self.code, self.regs = code, [0] * 16
        self.cf = self.zf = self.sf = self.of = 0
        self.rip = 0
    def step(self):
        b, i, width, ext = self.code, 0, 32, 0
        if b[0] == 0x41:
            ext, i = 8, 1
        elif b[0] == 0x48:
            width, i = 64, 1
        modrm, count = b[i + 1], b[i + 2]
        reg, op = (modrm & 7) + ext, (modrm >> 3) & 7
        mask = (1 << width) - 1
        val = self.regs[reg] & mask
        c = count & (31 if width == 32 else 63)
        if c == 0:
            result = val
        else:
            if op == 4:
                self.cf = (val >> (width - c)) & 1
                result = (val << c) & mask
            elif op == 5:
                self.cf = (val >> (c - 1)) & 1
                result = val >> c
            else:
                signed = val - (1 << width) if val >> (width - 1) else val
                self.cf = (signed >> (c - 1)) & 1
                result = (signed >> c) & mask
            self.zf = int(result == 0)
            self.sf = (result >> (width - 1)) & 1
            self.of = 0
        self.regs[reg] = result & mask
_sib = types.ModuleType("node115_blst_field_ops")
_sib.Cpu, _sib.Memory, _sib.CODE_BASE = _Cpu, object, 0x1000
sys.modules["node115_blst_field_ops"] = _sib
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import io
def _suite_ok():
    suite = unittest.TestLoader().loadTestsFromTestCase(m.ShiftCountZero)
    return unittest.TextTestRunner(stream=io.StringIO()).run(suite).wasSuccessful()

class T(unittest.TestCase):
    def test_rebound_x_constant(self):
        orig = m.X
        m.X = 0
        try:
            self.assertTrue(_suite_ok())
        finally:
            m.X = orig

    def test_control(self):
        self.assertTrue(_suite_ok())

if __name__ == "__main__":
    unittest.main()
