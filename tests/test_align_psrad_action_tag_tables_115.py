import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_tag_tables_115 as mod
ENTRY = 0x400000
class Img:
    def __init__(self, code): self.code = bytes(code)
    def read(self, va, n): return (self.code[va - ENTRY:va - ENTRY + n] + bytes(n))[:n]
def run(code, addr):
    mem = mod.Mem(Img(code)); mem.add(0x10000000, 0x100)
    e = mod.Emu(mem); e.rip = ENTRY; e.r[0] = addr; e.xmm[0] = 0xffffffff
    e.step(); return e
class T(unittest.TestCase):
    def test_psrad_unaligned_refused(self):
        with self.assertRaises(mod.Fault): run([0x66,0x0f,0xe2,0x00], 0x10000001)
    def test_aligned_and_register_controls(self):
        run([0x66,0x0f,0xe2,0x00], 0x10000000)
        run([0x66,0x0f,0xe2,0xc1], 0x10000001)

if __name__ == "__main__": unittest.main()
