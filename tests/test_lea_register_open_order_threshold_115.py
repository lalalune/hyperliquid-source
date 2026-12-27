import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import open_order_threshold_115 as mod
def dec(code):
    return mod.decode_one(bytes(code) + bytes(16), 0, 0x400000)
class T(unittest.TestCase):
    def test_lea_register_refused(self):
        for code in ([0x8d, 0xc0], [0x48, 0x8d, 0xc0], [0x48, 0x8d, 0xff]):
            with self.assertRaises(mod.EvidenceError):
                dec(code)
    def test_lea_memory_controls(self):
        self.assertEqual(dec([0x48, 0x8d, 0x05, 0, 0, 0, 0]).op, "lea")
        self.assertEqual(dec([0x48, 0x8d, 0x00]).op, "lea")

if __name__ == "__main__": unittest.main()
