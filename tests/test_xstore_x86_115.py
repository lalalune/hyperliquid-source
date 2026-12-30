import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


class XstoreTests(unittest.TestCase):
    def test_decode(self):
        row = dec([0x0F, 0xA7, 0xC0])
        self.assertEqual((row.op, row.size, row.width), ("xstore-rng", 3, 8))

    def test_rep_form(self):
        row = dec([0xF3, 0x0F, 0xA7, 0xC0])
        self.assertEqual((row.op, row.size), ("xstore-rng", 4))

    def test_step_halts_untouched(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x1122334455667788
        m.cf, m.zf = True, False
        with self.assertRaises(x86_115.Halt):
            m.step(dec([0x0F, 0xA7, 0xC0]))
        self.assertEqual(m.regs[x86_115.RAX], 0x1122334455667788)
        self.assertEqual((m.cf, m.zf), (True, False))

    def test_other_modrm_rejected(self):
        # 0F A7 C1 is not an instruction; C8+ is XCRYPT, not XSTORE.
        for raw in ([0x0F, 0xA7, 0xC1], [0x0F, 0xA7, 0x01]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)

if __name__ == "__main__":
    unittest.main()
