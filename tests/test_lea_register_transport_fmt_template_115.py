import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_fmt_template_115 as mod
class T(unittest.TestCase):
    def test_lea_register_refused(self):
        for code in ([0x8d, 0xc0], [0x48, 0x8d, 0xc0], [0x48, 0x8d, 0xff]):
            with self.assertRaises(ValueError):
                mod.Decoder(bytes(code) + bytes(16), 0x400000).decode(0)
    def test_lea_memory_controls(self):
        ins = mod.Decoder(bytes([0x48, 0x8d, 0x05, 0, 0, 0, 0]) + bytes(16), 0x400000).decode(0)
        self.assertEqual(ins[1], "lea")
        ins = mod.Decoder(bytes([0x48, 0x8d, 0x00]) + bytes(16), 0x400000).decode(0)
        self.assertEqual(ins[1], "lea")

if __name__ == "__main__": unittest.main()
