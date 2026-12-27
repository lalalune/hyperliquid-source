import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import dex_registry_container_writers_115 as mod
class Img:
    def __init__(self, code): self.code = bytes(code); self.cache = {}
    def read(self, va, n): return (self.code + bytes(n))[:n]
def dec(code): return mod.decode(Img(code), 0x400000)
class T(unittest.TestCase):
    def test_f3_forms_refused(self):
        for code in ([0xf3,0x0f,0x10,0x00],[0xf3,0x0f,0x11,0x00],
                     [0xf3,0x0f,0x28,0x00],[0xf3,0x0f,0x29,0x00],[0xf3,0x0f,0x57,0xc0]):
            with self.assertRaises(mod.Reject): dec(code)
    def test_plain_and_66_controls(self):
        for code in ([0x0f,0x10,0x00],[0x0f,0x11,0x00],[0x66,0x0f,0x10,0x00],
                     [0x0f,0x28,0x00],[0x66,0x0f,0x28,0x00],[0x0f,0x57,0xc0],[0x66,0x0f,0x57,0xc0]):
            dec(code)

if __name__ == "__main__": unittest.main()
