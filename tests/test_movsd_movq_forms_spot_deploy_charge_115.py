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

LOW = struct.pack("<Q", 0x3FF0000000000000)
HI = b"\xAA"*8

class MovsdMovqFormTests(unittest.TestCase):
    def test_movsd_load_register_merges_upper(self):
        # f2 0f 10 c1 movsd xmm0, xmm1: low from src, upper of dest kept
        m = machine([0xf2,0x0f,0x10,0xc1], xmm={0: b"\x11"*8+HI, 1: LOW+b"\x22"*8})
        m.step()
        self.assertEqual(m.xmm[0], LOW+HI)
    def test_movsd_store_register_merges_upper(self):
        # f2 0f 11 c1 movsd xmm1, xmm0
        m = machine([0xf2,0x0f,0x11,0xc1], xmm={0: LOW+b"\x22"*8, 1: b"\x11"*8+HI})
        m.step()
        self.assertEqual(m.xmm[1], LOW+HI)
    def test_movsd_load_memory_zeroes_upper_control(self):
        m = machine([0xf2,0x0f,0x10,0x01], regs={cpu.RCX: 0x5000}, xmm={0: b"\xff"*16})
        m.store(0x5000, 8, 0x3FF0000000000000)
        m.step()
        self.assertEqual(m.xmm[0], LOW+bytes(8))
    def test_movq_store_memory_and_movd_store_r32(self):
        # 66 48 0f 7e 0a movq [rdx], xmm1
        m = machine([0x66,0x48,0x0f,0x7e,0x0a], regs={cpu.RDX: 0x5000},
                    xmm={1: struct.pack("<Q", 0x1122334455667788)+bytes(8)})
        m.step()
        self.assertEqual(m.load(0x5000, 8), 0x1122334455667788)
        # 66 0f 7e c8 movd eax, xmm1 (no REX.W): low dword, upper cleared
        m2 = machine([0x66,0x0f,0x7e,0xc8], regs={cpu.RAX: 0xAAAAAAAAAAAAAAAA},
                     xmm={1: struct.pack("<Q", 0x1122334455667788)+bytes(8)})
        m2.step()
        self.assertEqual(m2.get(cpu.RAX, 64), 0x55667788)
    def test_unknown_source_stays_unknown(self):
        m = machine([0xf2,0x0f,0x10,0xc1], xmm={0: b"\x11"*8+HI})
        m.step()  # xmm1 unknown
        self.assertIsNone(m.xmm[0])

if __name__ == "__main__":
    unittest.main()
