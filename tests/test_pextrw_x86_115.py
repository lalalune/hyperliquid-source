import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


# Word lanes [0x1111, 0x2222, 0x8003, 0x4444,
#             0x5555, 0x6666, 0x7777, 0xF00D], little-endian.
WORDS = 0xF00D7777666655554444800322221111


class PextrwTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        m.xmm[1] = WORDS
        return m

    def test_pextrw_extracts_selected_word(self):
        # 66 0F C5 is PEXTRW r32, xmm, imm8; only the insert sibling
        # 66 0F C4 pinsrw decoded, so this was "undecodable opcode".
        m = self.machine()
        step(m, [0x66, 0x0F, 0xC5, 0xC1, 0x00])  # pextrw eax, xmm1, 0
        self.assertEqual(m.regs[x86_115.RAX], 0x1111)
        step(m, [0x66, 0x0F, 0xC5, 0xC9, 0x07])  # pextrw ecx, xmm1, 7
        self.assertEqual(m.regs[x86_115.RCX], 0xF00D)

    def test_pextrw_zero_extends_destination(self):
        # The 16-bit result is zero-extended into the 32-bit
        # destination (and so clears the upper half of the 64-bit
        # register), it is not merged into the old value.
        m = self.machine()
        m.regs[x86_115.RAX] = 0xFFFFFFFFFFFFFFFF
        step(m, [0x66, 0x0F, 0xC5, 0xC1, 0x02])  # pextrw eax, xmm1, 2
        self.assertEqual(m.regs[x86_115.RAX], 0x8003)

    def test_pextrw_immediate_is_masked_to_lane(self):
        # Only imm8[2:0] selects the word lane.
        m = self.machine()
        step(m, [0x66, 0x0F, 0xC5, 0xC1, 0x0A])  # pextrw eax, xmm1, 0x0A
        self.assertEqual(m.regs[x86_115.RAX], 0x8003)

    def test_sibling_pinsrw_unchanged(self):
        m = self.machine()
        m.xmm[0] = 0
        m.regs[x86_115.RAX] = 0xBEEF
        step(m, [0x66, 0x0F, 0xC4, 0xC0, 0x03])  # pinsrw xmm0, eax, 3
        self.assertEqual(m.xmm[0], 0xBEEF << 48)


if __name__ == "__main__":
    unittest.main()
