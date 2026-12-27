import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import struct
import decimal_scaled_u64 as cpu
import spot_deploy_charge_115 as mod

class StubImage:
    def __init__(self, raw): self.data = bytes(raw) + bytes(16)
    def fetch(self, va): return cpu.decode(self.data, va, va)
    def read_only(self, va): return None

def machine(raw, regs=None, xmm=None):
    m = mod.FloatMachine(StubImage(raw))
    for r, v in (regs or {}).items(): m.set_reg(r, v)
    for r, v in (xmm or {}).items(): m.xmm[r] = v
    return m

def xd(v): return struct.pack("<d", v) + b"\xAA"*8
def low(m, r=0): return struct.unpack("<d", m.xmm[r][:8])[0]

class DivsdMulsdTests(unittest.TestCase):
    def test_divsd_register_source_is_xmm(self):
        # f2 0f 5e c1 divsd xmm0, xmm1: 6.0 / 2.0, not 6.0 / rcx-bits
        m = machine([0xf2,0x0f,0x5e,0xc1],
                    regs={cpu.RCX: struct.unpack("<Q", struct.pack("<d", 100.0))[0]},
                    xmm={0: xd(6.0), 1: xd(2.0)})
        m.step()
        self.assertEqual(low(m), 3.0)
        self.assertEqual(m.xmm[0][8:], b"\xAA"*8)
    def test_divsd_unknown_source_stays_unknown(self):
        m = machine([0xf2,0x0f,0x5e,0xc1],
                    regs={cpu.RCX: struct.unpack("<Q", struct.pack("<d", 2.0))[0]},
                    xmm={0: xd(6.0)})
        m.step()  # xmm1 unknown
        self.assertIsNone(m.xmm[0])
    def test_divsd_unknown_dest_stays_unknown(self):
        m = machine([0xf2,0x0f,0x5e,0xc1], xmm={1: xd(2.0)})
        m.step()
        self.assertIsNone(m.xmm[0])
    def test_mulsd_unknown_source_stays_unknown(self):
        # f2 0f 59 c1 mulsd xmm0, xmm1 with xmm1 unknown
        m = machine([0xf2,0x0f,0x59,0xc1], xmm={0: xd(6.0)})
        m.step()
        self.assertIsNone(m.xmm[0])
    def test_mulsd_known_control(self):
        m = machine([0xf2,0x0f,0x59,0xc1], xmm={0: xd(2.0), 1: xd(3.0)})
        m.step()
        self.assertEqual(low(m), 6.0)
    def test_ucomisd_unknown_flags_unknown(self):
        # 66 0f 2e c1 ucomisd xmm0, xmm1 with xmm1 unknown
        m = machine([0x66,0x0f,0x2e,0xc1], xmm={0: xd(1.0)})
        m.step()
        self.assertEqual(m.flags, [None]*5)
    def test_cvttsd2si_unknown_source(self):
        # f2 0f 2c c1 cvttsd2si eax, xmm1 with xmm1 unknown
        m = machine([0xf2,0x0f,0x2c,0xc1], regs={cpu.RAX: 7})
        m.step()
        self.assertIsNone(m.get(cpu.RAX, 64))

if __name__ == "__main__":
    unittest.main()
