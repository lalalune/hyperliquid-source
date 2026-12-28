import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import struct
import vault_amount_helper115 as cpu

class StubImage:
    blob = bytes(64)
    def offset(self, va): return va

def run(code, regs=None, xmm=None):
    raw = bytes(code) + bytes(16)
    row = cpu.decode(lambda va, n: raw[va:va + n], 0)
    m = cpu.Machine(StubImage())
    for r, v in (regs or {}).items(): m.regs[r] = v
    for r, v in (xmm or {}).items(): m.xmm[r] = v
    m.step(row)
    return row, m

def low_double(m, reg=0):
    return struct.unpack("<d", struct.pack("<Q", m.xmm[reg] & 0xFFFFFFFFFFFFFFFF))[0]

class CvtWidthTests(unittest.TestCase):
    def test_cvtsi2sd_66_ignored(self):
        # 66 f2 0f 2a c1 cvtsi2sd xmm0, ecx: 66h is ignored, source is r/m32
        row, m = run([0x66,0xf2,0x0f,0x2a,0xc1], regs={cpu.RCX: 65536})
        self.assertEqual(low_double(m), 65536.0)
    def test_cvtsi2sd_66_after_f2_ignored(self):
        # f2 66 0f 2a c1: same native form, still r/m32
        row, m = run([0xf2,0x66,0x0f,0x2a,0xc1], regs={cpu.RCX: 65536})
        self.assertEqual(low_double(m), 65536.0)
    def test_cvttsd2si_66_ignored(self):
        # 66 f2 0f 2c c1 cvttsd2si eax, xmm1: destination is r32
        bits = struct.unpack("<Q", struct.pack("<d", 70000.0))[0]
        row, m = run([0x66,0xf2,0x0f,0x2c,0xc1], xmm={1: bits})
        self.assertEqual(m.regs[cpu.RAX] & 0xFFFFFFFF, 70000)
    def test_plain_controls(self):
        row, m = run([0xf2,0x0f,0x2a,0xc1], regs={cpu.RCX: 65536})
        self.assertEqual(low_double(m), 65536.0)
        bits = struct.unpack("<Q", struct.pack("<d", 70000.0))[0]
        row, m = run([0xf2,0x0f,0x2c,0xc1], xmm={1: bits})
        self.assertEqual(m.regs[cpu.RAX] & 0xFFFFFFFF, 70000)
    def test_rexw_control(self):
        # f2 48 0f 2a c1 cvtsi2sd xmm0, rcx
        row, m = run([0xf2,0x48,0x0f,0x2a,0xc1],
                     regs={cpu.RCX: 0xFFFFFFFFFFFFFFFF})
        self.assertEqual(low_double(m), -1.0)

if __name__ == "__main__":
    unittest.main()
