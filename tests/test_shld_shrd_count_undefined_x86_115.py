import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def step(m, raw):
    data = bytes(raw) + bytes(16)
    return m.step(x86_115.decode(lambda va, n: data[va:va + n], 0))


class ShldShrdCountTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x1234
        m.regs[x86_115.RDX] = 0x5678
        return m

    def test_word_count_above_16_is_undefined_and_refused(self):
        # Count is masked to 5 bits, so only the 16-bit form can
        # exceed the operand size; Intel leaves result/flags
        # undefined there instead of the invented rotation.
        for raw in ([0x66, 0x0F, 0xA4, 0xD0, 17],   # shld ax, dx, 17
                    [0x66, 0x0F, 0xAC, 0xD0, 31],   # shrd ax, dx, 31
                    [0x66, 0x0F, 0xA5, 0xD0]):      # shld ax, dx, cl
            m = self.machine()
            m.regs[x86_115.RCX] = 17
            with self.assertRaises(x86_115.Halt, msg=str(raw)):
                step(m, raw)
            self.assertEqual(m.regs[x86_115.RAX], 0x1234, raw)

    def test_count_at_width_still_defined(self):
        m = self.machine()
        step(m, [0x66, 0x0F, 0xA4, 0xD0, 16])  # shld ax, dx, 16
        self.assertEqual(m.regs[x86_115.RAX] & 0xFFFF, 0x5678)
        self.assertFalse(m.cf)  # last bit out is bit 0 of 0x1234
        m = self.machine()
        step(m, [0x66, 0x0F, 0xAC, 0xD0, 16])  # shrd ax, dx, 16
        self.assertEqual(m.regs[x86_115.RAX] & 0xFFFF, 0x5678)
        self.assertFalse(m.cf)  # last bit out is bit 15 of 0x1234


if __name__ == "__main__":
    unittest.main()
