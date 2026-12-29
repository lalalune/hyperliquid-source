import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class LastRepPrefixTests(unittest.TestCase):
    def test_last_f2_f3_is_mandatory_prefix(self):
        # F2 F3 0F10 = movss (F3 last); F3 F2 0F10 = movsd (F2 last)
        row = x86_115.decode(window([0xF2, 0xF3, 0x0F, 0x10, 0xC1]), 0)
        self.assertEqual((row.op, row.width), ("movss", 4))
        row = x86_115.decode(window([0xF3, 0xF2, 0x0F, 0x10, 0xC1]), 0)
        self.assertEqual((row.op, row.width), ("movsd", 8))

    def test_last_f2_f3_string_repeat(self):
        # F2 F3 A4 = rep movsb; F3 F2 A6 = repne cmpsb
        row = x86_115.decode(window([0xF2, 0xF3, 0xA4]), 0)
        self.assertEqual((row.op, row.target), ("movs", 1))
        row = x86_115.decode(window([0xF3, 0xF2, 0xA6]), 0)
        self.assertEqual((row.op, row.target), ("cmps", 2))

    def test_last_f2_f3_tzcnt_lzcnt(self):
        row = x86_115.decode(window([0xF2, 0xF3, 0x0F, 0xBC, 0xC3]), 0)
        self.assertEqual(row.op, "tzcnt")
        row = x86_115.decode(window([0xF2, 0xF3, 0x0F, 0xBD, 0xC3]), 0)
        self.assertEqual(row.op, "lzcnt")
        # F2 last: neither tzcnt/lzcnt nor bsf/bsr
        for raw in ([0xF3, 0xF2, 0x0F, 0xBC, 0xC3],
                    [0xF3, 0xF2, 0x0F, 0xBD, 0xC3],
                    [0xF2, 0x0F, 0xBD, 0xC3]):
            with self.assertRaises(x86_115.EvidenceError, msg=raw):
                x86_115.decode(window(raw), 0)

    def test_plain_controls_unchanged(self):
        self.assertEqual(x86_115.decode(window([0xF3, 0x0F, 0x10, 0xC1]), 0).op, "movss")
        self.assertEqual(x86_115.decode(window([0xF2, 0x0F, 0x10, 0xC1]), 0).op, "movsd")
        self.assertEqual(x86_115.decode(window([0x0F, 0xBC, 0xC3]), 0).op, "bsf")
        self.assertEqual(x86_115.decode(window([0x0F, 0xBD, 0xC3]), 0).op, "bsr")


if __name__ == "__main__":
    unittest.main()
