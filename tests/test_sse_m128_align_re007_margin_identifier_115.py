import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re007_margin_identifier_115 as mod
ENTRY = 0x400000
ALIGNED = 0x10000000
UNALIGNED = ALIGNED + 1
class Img(mod.Image):
    def __init__(self, code):
        self.cache = {}
        self.code = bytes(code)
    def read(self, va, n):
        off = va - ENTRY
        return (self.code[off:off + n] + bytes(n))[:n]
def run(op, addr):
    # mov eax, addr ; <op> xmm0, [rax] ; ret
    code = [0xb8] + list(struct.pack("<I", addr)) + list(op) + [0xc3]
    m = mod.Machine(Img(code), {})
    m.store(addr, (1 << 128) - 1, 16)
    m.xmm[0] = (1 << 128) - 1
    m.run(ENTRY)
    return m
class SseM128AlignTests(unittest.TestCase):
    def test_pcmpeqb_unaligned_refused(self):
        with self.assertRaises(mod.Reject): run([0x66,0x0f,0x74,0x00], UNALIGNED)
    def test_pand_unaligned_refused(self):
        with self.assertRaises(mod.Reject): run([0x66,0x0f,0xdb,0x00], UNALIGNED)

    def test_movaps_unaligned_refused(self):
        with self.assertRaises(mod.Reject): run([0x0f,0x28,0x00], UNALIGNED)
        with self.assertRaises(mod.Reject): run([0x0f,0x29,0x00], UNALIGNED)
        run([0x0f,0x28,0x00], ALIGNED); run([0x0f,0x29,0x00], ALIGNED)
        run([0x0f,0x10,0x00], UNALIGNED); run([0x0f,0x11,0x00], UNALIGNED)
    def test_aligned_controls(self):
        self.assertEqual(run([0x66,0x0f,0x74,0x00], ALIGNED).xmm[0], (1 << 128) - 1)
        self.assertEqual(run([0x66,0x0f,0xdb,0x00], ALIGNED).xmm[0], (1 << 128) - 1)
    def test_register_controls(self):
        # pcmpeqb/pand xmm0, xmm1 need no alignment
        for op in ([0x66,0x0f,0x74,0xc1], [0x66,0x0f,0xdb,0xc1]):
            code = list(op) + [0xc3]
            m = mod.Machine(Img(code), {}); m.xmm[0] = m.xmm[1] = (1 << 128) - 1
            m.run(ENTRY)
            self.assertEqual(m.xmm[0], (1 << 128) - 1)
if __name__ == "__main__": unittest.main()
