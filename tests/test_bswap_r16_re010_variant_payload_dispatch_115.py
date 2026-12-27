import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_variant_payload_dispatch_115 as mod
class Img:
    def __init__(self, code): self.code = bytes(code)
    def read(self, va, n): return (self.code + bytes(n))[:n]
def dec(code): return mod.decode(Img(code), 0x400000)
class T(unittest.TestCase):
    def test_bswap_r16_refused(self):
        with self.assertRaises(mod.Fault): dec([0x66,0x0f,0xc8])
    def test_bswap_controls(self):
        dec([0x0f,0xc8]); dec([0x66,0x48,0x0f,0xc8]); dec([0x49,0x0f,0xc8])

if __name__ == "__main__": unittest.main()
