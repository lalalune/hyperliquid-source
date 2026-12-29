import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class Bswap16UndefinedTests(unittest.TestCase):
    def test_16bit_form_refused(self):
        for reg in range(8):
            with self.assertRaises(x86_115.EvidenceError):
                x86_115.decode(window([0x66, 0x0F, 0xC8 + reg]), 0)
        # REX.B without REX.W is still the undefined 16-bit form.
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x66, 0x41, 0x0F, 0xC8]), 0)

    def test_32bit_form_zero_extends(self):
        machine = x86_115.Machine(None)
        machine.regs[0] = 0xDEADBEEF11223344
        row = x86_115.decode(window([0x0F, 0xC8]), 0)
        self.assertEqual(row.width, 4)
        machine.step(row)
        self.assertEqual(machine.regs[0], 0x44332211)

    def test_64bit_forms_swap_full_register(self):
        for raw in ([0x48, 0x0F, 0xC8], [0x66, 0x48, 0x0F, 0xC8]):
            machine = x86_115.Machine(None)
            machine.regs[0] = 0xDEADBEEF11223344
            row = x86_115.decode(window(raw), 0)
            self.assertEqual(row.width, 8)
            machine.step(row)
            self.assertEqual(machine.regs[0], 0x44332211EFBEADDE)


if __name__ == "__main__":
    unittest.main()
