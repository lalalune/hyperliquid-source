import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node_runtime_cli_validators_115 as mod
class Img:
    def __init__(self, code): self.code = bytes(code) + bytes(16)
    def read(self, va, n): return self.code[va - 0x400000:va - 0x400000 + n]
def emu(code):
    e = mod.Emu(Img(code)); e.ip = 0x400000; return e
class T(unittest.TestCase):
    def test_lea_register_refused(self):
        for code in ([0x8d, 0xc0], [0x48, 0x8d, 0xc0], [0x48, 0x8d, 0xff]):
            with self.assertRaises(mod.Unsupported):
                emu(code).step()
    def test_lea_memory_controls(self):
        e = emu([0x48, 0x8d, 0x05, 0, 0, 0, 0]); e.step()
        self.assertEqual(e.regs[0], 0x400007)
        e = emu([0x48, 0x8d, 0x00]); e.regs[0] = 0x6000; e.step()
        self.assertEqual(e.regs[0], 0x6000)

if __name__ == "__main__": unittest.main()
