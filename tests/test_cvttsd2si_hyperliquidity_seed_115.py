import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import struct
import decimal_scaled_u64 as cpu
import hyperliquidity_seed_115 as mod

class StubImage:
    def __init__(self, raw):
        self.data = bytes(raw) + bytes(16)
    def fetch(self, va):
        return cpu.decode(self.data, va, va)
    def read_only(self, va):
        return None

def machine(raw, value=3.7):
    m = mod.Machine(StubImage(raw))
    if value is not None:
        m.xmm[1] = struct.pack("<d", value) + bytes(8)
    m.set_reg(cpu.RAX, 0xAAAAAAAAAAAAAAAA)
    m.step()
    return m

class Cvttsd2siTests(unittest.TestCase):
    def test_r32_form(self):
        # f2 0f 2c c1 cvttsd2si eax, xmm1: truncate, upper cleared
        m = machine([0xf2, 0x0f, 0x2c, 0xc1])
        self.assertEqual(m.regs[cpu.RAX], 3)
    def test_r32_indefinite(self):
        m = machine([0xf2, 0x0f, 0x2c, 0xc1], value=float("nan"))
        self.assertEqual(m.regs[cpu.RAX], 0x80000000)
    def test_unknown_source_is_unknown(self):
        m = machine([0xf2, 0x48, 0x0f, 0x2c, 0xc1], value=None)
        self.assertIsNone(m.get(cpu.RAX, 64))
    def test_r64_control(self):
        m = machine([0xf2, 0x48, 0x0f, 0x2c, 0xc1], value=-3.7)
        self.assertEqual(m.regs[cpu.RAX], (1 << 64) - 3)

if __name__ == "__main__":
    unittest.main()
