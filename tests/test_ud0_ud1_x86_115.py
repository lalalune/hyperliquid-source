import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[:count]


class Ud0Ud1Tests(unittest.TestCase):
    def test_ud1_decodes_with_modrm(self):
        row = x86_115.decode(window([0x0F, 0xB9, 0xC0]), 0x1000)
        self.assertEqual((row.op, row.size), ("ud1", 3))
        row = x86_115.decode(window([0x0F, 0xB9, 0x00]), 0x1000)
        self.assertEqual((row.op, row.size), ("ud1", 3))

    def test_ud0_decodes_with_modrm(self):
        row = x86_115.decode(window([0x0F, 0xFF, 0xC0]), 0x1000)
        self.assertEqual((row.op, row.size), ("ud0", 3))
        row = x86_115.decode(window([0x0F, 0xFF, 0x04, 0x25, 0, 0, 0, 0]), 0x1000)
        self.assertEqual((row.op, row.size), ("ud0", 8))

    def test_step_halts_like_ud2(self):
        for raw, name in (([0x0F, 0xB9, 0xC0], "ud1"),
                          ([0x0F, 0xFF, 0xC0], "ud0"),
                          ([0x0F, 0x0B], "ud2")):
            m = x86_115.Machine(None)
            with self.assertRaises(x86_115.Halt) as caught:
                m.step(x86_115.decode(window(raw), 0x1000))
            self.assertIn(name, str(caught.exception))


if __name__ == "__main__":
    unittest.main()
