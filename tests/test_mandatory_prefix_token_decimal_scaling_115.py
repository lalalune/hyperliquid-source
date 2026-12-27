import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_scaled_u64 as cpu
import token_decimal_scaling_115 as mod

class StubImage:
    def __init__(self, raw):
        self.data = bytes(raw) + bytes(16)
    def fetch(self, va):
        return cpu.decode(self.data, va, va)
    def read_only(self, va):
        return None

def machine(raw):
    m = mod.Machine(StubImage(raw))
    m.xmm[0] = bytes([0xF0] * 16)
    m.xmm[1] = bytes(range(16))
    return m

class MandatoryPrefixTests(unittest.TestCase):
    def test_f2_por_refused(self):
        # f2 66 0f eb c1 is #UD, not por (F2 wins over 66h)
        with self.assertRaises(cpu.ToolError):
            machine([0xf2, 0x66, 0x0f, 0xeb, 0xc1]).step()
    def test_f3_pcmpeqd_refused(self):
        with self.assertRaises(cpu.ToolError):
            machine([0xf3, 0x66, 0x0f, 0x76, 0xc1]).step()
    def test_f2_movdqa_refused(self):
        with self.assertRaises(cpu.ToolError):
            machine([0x66, 0xf2, 0x0f, 0x6f, 0xc1]).step()
    def test_controls_unchanged(self):
        m = machine([0x66, 0x0f, 0xeb, 0xc1]); m.step()
        self.assertEqual(m.xmm[0], bytes(a | b for a, b in zip(bytes([0xF0]*16), bytes(range(16)))))
        m = machine([0x66, 0x0f, 0x6f, 0xc1]); m.step()
        self.assertEqual(m.xmm[0], bytes(range(16)))

if __name__ == "__main__":
    unittest.main()
