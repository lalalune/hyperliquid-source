import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


class LkgsTests(unittest.TestCase):
    def test_decode_register_and_memory(self):
        # LKGS r/m16 is F2 0F 00 /6 (FRED load kernel GS base).
        row = dec([0xF2, 0x0F, 0x00, 0xF0])       # lkgs ax
        self.assertEqual((row.op, row.size, row.width), ("lkgs", 4, 2))
        self.assertEqual(row.a, ("r", x86_115.RAX))
        row = dec([0xF2, 0x0F, 0x00, 0x30])       # lkgs word ptr [rax]
        self.assertEqual((row.op, row.size), ("lkgs", 4))
        self.assertEqual(row.a[0], "m")

    def test_step_halts_privileged_untouched(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x1122334455667788
        m.cf, m.zf, m.sf, m.of, m.pf = True, False, True, False, True
        with self.assertRaises(x86_115.Halt):
            m.step(dec([0xF2, 0x0F, 0x00, 0xF0]))
        self.assertEqual(m.regs[x86_115.RAX], 0x1122334455667788)
        self.assertEqual((m.cf, m.zf, m.sf, m.of, m.pf),
                         (True, False, True, False, True))

    def test_rex_counted_in_length(self):
        row = dec([0xF2, 0x48, 0x0F, 0x00, 0xF0])
        self.assertEqual((row.op, row.size, row.width), ("lkgs", 5, 2))

    def test_other_forms_rejected(self):
        # Plain 0F 00 /6 is reserved, 66/F3 forms are not LKGS, and
        # F2 0F 00 with another /digit is a different encoding.
        for raw in ([0x0F, 0x00, 0xF0], [0x66, 0x0F, 0x00, 0xF0],
                    [0xF3, 0x0F, 0x00, 0xF0], [0xF2, 0x0F, 0x00, 0xE8]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
