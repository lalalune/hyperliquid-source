import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


# Word lanes low->high: dest [FFFF,8000,7FFF,0002,1234,FFFE,4000,0000],
# src [0002,FFFF,0002,8000,0010,0003,4000,FFFF].
LEFT = 0x00004000FFFE123400027FFF8000FFFF
RIGHT = 0xFFFF40000003001080000002FFFF0002


class PmulTests(unittest.TestCase):
    def machine(self, left=LEFT, right=RIGHT):
        m = x86_115.Machine(None)
        m.xmm[0] = left
        m.xmm[1] = right
        return m

    def test_pmullw_low_signed_word(self):
        # -1*2=FFFE, -32768*-1 low 8000, 32767*2=FFFE, 2*-32768 low 0,
        # 0x1234*0x10 low 2340, -2*3=FFFA, 0x4000^2 low 0, 0.
        m = self.machine()
        step(m, [0x66, 0x0F, 0xD5, 0xC1])  # pmullw xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x00000000FFFA23400000FFFE8000FFFE)

    def test_pmulhw_high_signed_word(self):
        m = self.machine()
        step(m, [0x66, 0x0F, 0xE5, 0xC1])  # pmulhw xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x00001000FFFF0001FFFF00000000FFFF)

    def test_pmulhuw_high_unsigned_word(self):
        m = self.machine()
        step(m, [0x66, 0x0F, 0xE4, 0xC1])  # pmulhuw xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x0000100000020001000100007FFF0001)

    def test_pmuludq_unsigned_low_dwords(self):
        # Only the low dword of each qword lane multiplies:
        # FFFFFFFF*2 and 2*80000000, high dwords ignored.
        m = self.machine(0x8000000000000002FFFFFFFFFFFFFFFF,
                         0x7FFFFFFF800000001234567800000002)
        step(m, [0x66, 0x0F, 0xF4, 0xC1])  # pmuludq xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x000000010000000000000001FFFFFFFE)

    def test_memory_source(self):
        m = self.machine(LEFT, 0)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, RIGHT.to_bytes(16, "little"))
        step(m, [0x66, 0x0F, 0xD5, 0x00])  # pmullw xmm0, [rax]
        self.assertEqual(m.xmm[0], 0x00000000FFFA23400000FFFE8000FFFE)


if __name__ == "__main__":
    unittest.main()
