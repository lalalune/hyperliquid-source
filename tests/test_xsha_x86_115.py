import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


class XshaTests(unittest.TestCase):
    def test_decode(self):
        for modrm, op in ((0xC0, "montmul"), (0xC8, "xsha1"),
                          (0xD0, "xsha256")):
            row = dec([0xF3, 0x0F, 0xA6, modrm])
            self.assertEqual((row.op, row.size, row.width), (op, 4, 8))

    def test_plain_form(self):
        row = dec([0x0F, 0xA6, 0xC8])
        self.assertEqual((row.op, row.size), ("xsha1", 3))

    def test_step_halts_untouched(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x1122334455667788
        m.cf, m.zf = True, False
        with self.assertRaises(x86_115.Halt):
            m.step(dec([0xF3, 0x0F, 0xA6, 0xD0]))
        self.assertEqual(m.regs[x86_115.RAX], 0x1122334455667788)
        self.assertEqual((m.cf, m.zf), (True, False))

    def test_other_modrm_rejected(self):
        for raw in ([0xF3, 0x0F, 0xA6, 0xD8], [0xF3, 0x0F, 0xA6, 0xC1]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)

if __name__ == "__main__":
    unittest.main()
