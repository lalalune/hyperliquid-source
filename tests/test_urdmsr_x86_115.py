import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


class UrdmsrTests(unittest.TestCase):
    def test_decode(self):
        # URDMSR rcx, rax is F2 0F 38 F8 C1: the r/m register
        # receives the MSR value, the reg operand holds the
        # MSR address.
        row = dec([0xF2, 0x0F, 0x38, 0xF8, 0xC1])
        self.assertEqual((row.op, row.size, row.width), ("urdmsr", 5, 8))
        self.assertEqual((row.a, row.b), (("r", 1), ("r", 0)))

    def test_step_halts_untouched(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x1122334455667788
        m.regs[x86_115.RCX] = 0x99
        m.cf, m.zf, m.sf, m.of, m.pf = True, False, True, False, True
        with self.assertRaises(x86_115.Halt):
            m.step(dec([0xF2, 0x0F, 0x38, 0xF8, 0xC1]))
        self.assertEqual(m.regs[x86_115.RCX], 0x99)
        self.assertEqual((m.cf, m.zf, m.sf, m.of, m.pf),
                         (True, False, True, False, True))

    def test_rex_counted_in_length(self):
        row = dec([0xF2, 0x48, 0x0F, 0x38, 0xF8, 0xC1])
        self.assertEqual((row.op, row.size), ("urdmsr", 6))

    def test_other_forms_rejected(self):
        # Plain/66 0F 38 F8 is not URDMSR, and the memory form
        # F2 0F 38 F8 /r is ENQCMD, a different instruction.
        for raw in ([0x0F, 0x38, 0xF8, 0xC1],
                    [0x66, 0xF2, 0x0F, 0x38, 0xF8, 0xC1],
                    [0xF2, 0x0F, 0x38, 0xF8, 0x01]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)

if __name__ == "__main__":
    unittest.main()
