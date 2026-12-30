import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


class XrstorsTests(unittest.TestCase):
    def test_decode(self):
        # XRSTORS is 0F C7 /3 with a memory operand.
        row = dec([0x0F, 0xC7, 0x18])
        self.assertEqual((row.op, row.size, row.width), ("xrstors", 3, 4))

    def test_rex_w_and_disp8_forms(self):
        row = dec([0x48, 0x0F, 0xC7, 0x18])
        self.assertEqual((row.op, row.size, row.width), ("xrstors", 4, 8))
        row = dec([0x0F, 0xC7, 0x58, 0x08])
        self.assertEqual((row.op, row.size), ("xrstors", 4))

    def test_step_halts_untouched(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x1122334455667788
        m.cf, m.zf = True, False
        with self.assertRaises(x86_115.Halt):
            m.step(dec([0x0F, 0xC7, 0x18]))
        self.assertEqual(m.regs[x86_115.RAX], 0x1122334455667788)
        self.assertEqual((m.cf, m.zf), (True, False))

    def test_other_forms_rejected(self):
        # Register form is not XRSTORS; 0F C7 /5 is XSAVES and
        # /4 is XSAVEC, different instructions not decoded here.
        for raw in ([0x0F, 0xC7, 0xD8], [0x0F, 0xC7, 0x28],
                    [0x0F, 0xC7, 0x20]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
