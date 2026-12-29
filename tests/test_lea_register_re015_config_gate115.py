import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re015_config_gate115 as mod
class T(unittest.TestCase):
    def test_lea_register_refused(self):
        for code in ([0x8d, 0xc0], [0x48, 0x8d, 0xc0], [0x48, 0x8d, 0xff]):
            with self.assertRaises(mod.EvidenceError):
                mod.decode(bytes(code), 0x400000)
    def test_lea_memory_controls(self):
        rows = mod.decode(bytes([0x48, 0x8d, 0x05, 0, 0, 0, 0]), 0x400000)
        self.assertEqual(rows[0]["kind"], "lea")
        rows = mod.decode(bytes([0x48, 0x8d, 0x00]), 0x400000)
        self.assertEqual(rows[0]["kind"], "lea")

if __name__ == "__main__": unittest.main()
