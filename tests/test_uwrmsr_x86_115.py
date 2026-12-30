import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


class UwrmsrTests(unittest.TestCase):
    def test_decode(self):
        # UWRMSR rcx, rax is F3 0F 38 F8 C8: the reg operand
        # holds the MSR address, the r/m register the value.
        row = dec([0xF3, 0x0F, 0x38, 0xF8, 0xC8])
        self.assertEqual((row.op, row.size, row.width), ("uwrmsr", 5, 8))
        self.assertEqual((row.a, row.b), (("r", 1), ("r", 0)))

    def test_step_halts_untouched(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x1122334455667788
        m.regs[x86_115.RCX] = 0x99
        m.cf, m.zf, m.sf, m.of, m.pf = True, False, True, False, True
        with self.assertRaises(x86_115.Halt):
            m.step(dec([0xF3, 0x0F, 0x38, 0xF8, 0xC8]))
        self.assertEqual(m.regs[x86_115.RAX], 0x1122334455667788)
        self.assertEqual((m.cf, m.zf, m.sf, m.of, m.pf),
                         (True, False, True, False, True))

    def test_rex_counted_in_length(self):
        row = dec([0xF3, 0x48, 0x0F, 0x38, 0xF8, 0xC8])
        self.assertEqual((row.op, row.size), ("uwrmsr", 6))

    def test_other_forms_rejected(self):
        # Plain/66 0F 38 F8 is not UWRMSR, and the memory form
        # F3 0F 38 F8 /r is ENQCMDS, a different instruction.
        for raw in ([0x0F, 0x38, 0xF8, 0xC8],
                    [0x66, 0xF3, 0x0F, 0x38, 0xF8, 0xC8],
                    [0xF3, 0x0F, 0x38, 0xF8, 0x01]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)

if __name__ == "__main__":
    unittest.main()
