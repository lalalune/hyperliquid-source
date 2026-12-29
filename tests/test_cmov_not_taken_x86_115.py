import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115

DEST = 0xAAAAAAAA11111111
SRC = 0xBBBBBBBB22222222


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class CmovNotTakenTests(unittest.TestCase):
    def step(self, raw, zf):
        machine = x86_115.Machine(None)
        machine.regs[0], machine.regs[1] = DEST, SRC
        machine.zf = zf
        machine.step(x86_115.decode(window(raw), 0))
        return machine

    def test_not_taken_r32_preserves_upper_bits(self):
        # 0F 44 C1 cmove eax, ecx with ZF=0: destination is untouched,
        # including bits 32..63 (no 32-bit write, so no zero-extension).
        self.assertEqual(self.step([0x0F, 0x44, 0xC1], zf=False).regs[0], DEST)

    def test_taken_r32_zero_extends(self):
        self.assertEqual(self.step([0x0F, 0x44, 0xC1], zf=True).regs[0],
                         SRC & 0xFFFFFFFF)

    def test_not_taken_r16_and_r64_untouched(self):
        self.assertEqual(self.step([0x66, 0x0F, 0x44, 0xC1], zf=False).regs[0], DEST)
        self.assertEqual(self.step([0x48, 0x0F, 0x44, 0xC1], zf=False).regs[0], DEST)
        self.assertEqual(self.step([0x48, 0x0F, 0x44, 0xC1], zf=True).regs[0], SRC)


if __name__ == "__main__":
    unittest.main()
