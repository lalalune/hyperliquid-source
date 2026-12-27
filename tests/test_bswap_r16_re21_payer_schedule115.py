import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re21_payer_schedule115 as mod
def dec(code): return mod.decode(bytes(code) + bytes(16), 0x400000)
class T(unittest.TestCase):
    def test_bswap_r16_refused(self):
        with self.assertRaises(mod.ToolError): dec([0x66,0x0f,0xc8])
    def test_bswap_controls(self):
        dec([0x0f,0xc8]); dec([0x66,0x48,0x0f,0xc8]); dec([0x49,0x0f,0xc8])

if __name__ == "__main__": unittest.main()
