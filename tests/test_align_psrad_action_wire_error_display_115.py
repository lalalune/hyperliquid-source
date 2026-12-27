import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_error_display_115 as mod
ENTRY = 0x400000
class Img:
    def __init__(self, code): self.code = bytes(code)
    def byte(self, va): return self.code[va - ENTRY]
    def read(self, va, n): return (self.code[va - ENTRY:va - ENTRY + n] + bytes(n))[:n]
    def q(self, va): return int.from_bytes(self.read(va, 8), "little")
def run(addr):
    m = mod.Machine(Img([0x66,0x0f,0xe2,0x00,0xc3]), bytes(mod.PSIZE))
    m.r[0] = addr; m.xmms[0] = 0xffffffff
    return m.run(ENTRY)
class T(unittest.TestCase):
    def test_psrad_unaligned_refused(self):
        with self.assertRaises(mod.Reject): run(mod.PB + 1)
    def test_aligned_and_register_controls(self):
        self.assertEqual(run(mod.PB), ("ret",))
        m = mod.Machine(Img([0x66,0x0f,0xe2,0xc1,0xc3]), bytes(mod.PSIZE))
        self.assertEqual(m.run(ENTRY), ("ret",))

if __name__ == "__main__": unittest.main()
