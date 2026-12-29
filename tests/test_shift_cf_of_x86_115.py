import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


class ShiftCarryOverflowTests(unittest.TestCase):
    def test_count_one_cf_and_of_are_defined(self):
        # SHL EAX,1: CF is the bit shifted out, OF = MSB(result) xor CF.
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x80000001
        step(m, [0xD1, 0xE0])
        self.assertEqual(m.regs[x86_115.RAX], 2)
        self.assertTrue(m.cf)
        self.assertTrue(m.of)
        self.assertNotIn("cf", m.unsupported_flags)
        self.assertNotIn("of", m.unsupported_flags)
        self.assertTrue(m.condition(0x2))  # jb/jc reads the defined CF
        self.assertTrue(m.condition(0x0))  # jo reads the defined OF

        # SHR EAX,1: CF is the original LSB, OF is the original MSB.
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x80000001
        step(m, [0xD1, 0xE8])
        self.assertEqual(m.regs[x86_115.RAX], 0x40000000)
        self.assertTrue(m.cf)
        self.assertTrue(m.of)

        # SAR EAX,1: CF is the original LSB, OF is cleared.
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x80000001
        step(m, [0xD1, 0xF8])
        self.assertEqual(m.regs[x86_115.RAX], 0xC0000000)
        self.assertTrue(m.cf)
        self.assertFalse(m.of)
        self.assertNotIn("of", m.unsupported_flags)

    def test_multi_bit_cf_defined_of_undefined(self):
        # SHL EAX,4: last bit out is original bit 28; OF undefined.
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0xF0000000
        step(m, [0xC1, 0xE0, 0x04])
        self.assertEqual(m.regs[x86_115.RAX], 0)
        self.assertTrue(m.cf)
        self.assertNotIn("cf", m.unsupported_flags)
        self.assertIn("of", m.unsupported_flags)

        # SHR EAX,2: last bit out is original bit 1.
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0xF
        step(m, [0xC1, 0xE8, 0x02])
        self.assertEqual(m.regs[x86_115.RAX], 3)
        self.assertTrue(m.cf)

        # SAR past the operand width: CF is the sign bit.
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x80
        step(m, [0xC0, 0xF8, 31])  # sar al, 31
        self.assertEqual(m.regs[x86_115.RAX] & 0xFF, 0xFF)
        self.assertTrue(m.cf)
        self.assertNotIn("cf", m.unsupported_flags)

    def test_shl_shr_count_at_width_cf_undefined(self):
        # Intel: CF is undefined for SHL/SHR when count >= operand size.
        for raw in ([0xC0, 0xE0, 8], [0xC0, 0xE8, 8]):  # shl/shr al, 8
            m = x86_115.Machine(None)
            m.regs[x86_115.RAX] = 0xFF
            step(m, raw)
            self.assertEqual(m.regs[x86_115.RAX] & 0xFF, 0)
            self.assertIn("cf", m.unsupported_flags)
            self.assertIn("of", m.unsupported_flags)

    def test_count_zero_and_cl_and_word_forms(self):
        # A masked count of 0 leaves flags and their markings unchanged.
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x1234
        m.cf = True
        m.of = True
        step(m, [0xC1, 0xE0, 0x00])  # shl eax, 0
        self.assertTrue(m.cf)
        self.assertTrue(m.of)
        self.assertEqual(m.unsupported_flags, set())

        # SHL RAX,CL with CL = 1.
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x8000000000000000
        m.regs[x86_115.RCX] = 1
        step(m, [0x48, 0xD3, 0xE0])
        self.assertEqual(m.regs[x86_115.RAX], 0)
        self.assertTrue(m.cf)

        # SHL AX,1 preserves the upper bits of RAX.
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0xDEADBEEF00008001
        step(m, [0x66, 0xD1, 0xE0])
        self.assertEqual(m.regs[x86_115.RAX], 0xDEADBEEF00000002)
        self.assertTrue(m.cf)
        self.assertTrue(m.of)


if __name__ == "__main__":
    unittest.main()
