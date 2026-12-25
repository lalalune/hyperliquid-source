import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


VALUE = 0x80017FFFFFFE000280004000C0001234


class ImmediateVectorShiftTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        m.xmm[0] = VALUE
        return m

    def test_psraw_arithmetic_word_lanes(self):
        # 66 0F 71 /4 is PSRAW xmm, imm8: the 0x71 group decoded
        # only /2 PSRLW and /6 PSLLW, so this raised
        # "unsupported vector shift".
        m = self.machine()
        step(m, [0x66, 0x0F, 0x71, 0xE0, 0x04])  # psraw xmm0, 4
        self.assertEqual(m.xmm[0], 0xF80007FFFFFF0000F8000400FC000123)

    def test_psraw_count_above_15_sign_fills(self):
        m = self.machine()
        step(m, [0x66, 0x0F, 0x71, 0xE0, 0xC8])  # psraw xmm0, 200
        self.assertEqual(m.xmm[0], 0xFFFF0000FFFF0000FFFF0000FFFF0000)

    def test_psllq_qword_lanes(self):
        # 66 0F 73 /6 is PSLLQ xmm, imm8; the 0x73 group decoded
        # only /2 PSRLQ and /7 PSLLDQ.
        m = self.machine()
        step(m, [0x66, 0x0F, 0x73, 0xF0, 0x08])  # psllq xmm0, 8
        self.assertEqual(m.xmm[0], 0x017FFFFFFE000200004000C000123400)

    def test_psllq_count_64_zeroes(self):
        m = self.machine()
        step(m, [0x66, 0x0F, 0x73, 0xF0, 0x40])  # psllq xmm0, 64
        self.assertEqual(m.xmm[0], 0)

    def test_psrldq_byte_shift(self):
        # 66 0F 73 /3 is PSRLDQ xmm, imm8 (whole-register byte
        # shift right, the mirror of the decoded PSLLDQ /7).
        m = self.machine()
        step(m, [0x66, 0x0F, 0x73, 0xD8, 0x04])  # psrldq xmm0, 4
        self.assertEqual(m.xmm[0], 0x0000000080017FFFFFFE000280004000)

    def test_psrldq_count_16_zeroes(self):
        m = self.machine()
        step(m, [0x66, 0x0F, 0x73, 0xD8, 0x10])  # psrldq xmm0, 16
        self.assertEqual(m.xmm[0], 0)

    def test_memory_destination_still_rejected(self):
        # The immediate-shift groups are register-only; a memory
        # r/m operand is #UD and must keep raising.
        for raw in ([0x66, 0x0F, 0x71, 0x20, 0x04],   # psraw [rax], 4
                    [0x66, 0x0F, 0x73, 0x30, 0x08],   # psllq [rax], 8
                    [0x66, 0x0F, 0x73, 0x18, 0x04]):  # psrldq [rax], 4
            with self.assertRaises(x86_115.EvidenceError):
                x86_115.decode(window(raw), 0)

    def test_sibling_shifts_unchanged(self):
        m = self.machine()
        step(m, [0x66, 0x0F, 0x71, 0xD0, 0x04])  # psrlw xmm0, 4
        self.assertEqual(m.xmm[0], 0x080007FF0FFF0000080004000C000123)
        m = self.machine()
        step(m, [0x66, 0x0F, 0x73, 0xD0, 0x08])  # psrlq xmm0, 8
        self.assertEqual(m.xmm[0], 0x0080017FFFFFFE000080004000C00012)
        m = self.machine()
        step(m, [0x66, 0x0F, 0x73, 0xF8, 0x04])  # pslldq xmm0, 4
        self.assertEqual(m.xmm[0], 0xFFFE000280004000C000123400000000)


if __name__ == "__main__":
    unittest.main()
