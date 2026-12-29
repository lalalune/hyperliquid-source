import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re11_storage_account_extcodecopy115 as mod
class Img:
    def __init__(self, code): self.c = bytes(code) + bytes(16)
    def code(self, va, size): return self.c[:size]
def run(code):
    m = mod.Machine(Img(code)); m.xmm[1] = (1 << 128) - 1; m.xmm[0] = 0
    m.step(0x1000); return m
class MmxFormTests(unittest.TestCase):
    def test_mmx_movq_refused(self):
        with self.assertRaises(mod.ToolError): run([0x0f,0x6f,0xc1])
        with self.assertRaises(mod.ToolError): run([0x0f,0x7f,0xc1])
    def test_mmx_logic_refused(self):
        with self.assertRaises(mod.ToolError): run([0x0f,0x74,0xc1])
        with self.assertRaises(mod.ToolError): run([0x0f,0xdb,0xc1])
        with self.assertRaises(mod.ToolError): run([0x0f,0xef,0xc1])
    def test_mmx_pmovmskb_refused(self):
        with self.assertRaises(mod.ToolError): run([0x0f,0xd7,0xc1])
    def test_xmm_controls(self):
        self.assertEqual(run([0x66,0x0f,0x6f,0xc1]).xmm[0], (1<<128)-1)
        self.assertEqual(run([0xf3,0x0f,0x6f,0xc1]).xmm[0], (1<<128)-1)
        run([0x66,0x0f,0x7f,0xc1]); run([0xf3,0x0f,0x7f,0xc1])
        run([0x66,0x0f,0x74,0xc1]); run([0x66,0x0f,0xdb,0xc1]); run([0x66,0x0f,0xef,0xc1])
        self.assertEqual(run([0x66,0x0f,0xd7,0xc1]).regs[0], 0xffff)
if __name__=="__main__": unittest.main()
