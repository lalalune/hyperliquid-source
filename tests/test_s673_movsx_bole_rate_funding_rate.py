import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['bole_rate115', 'funding_rate115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):

    def test_op(self):
        for name in MODULES:
            with self.subTest(name):
                m=importlib.import_module(name)
                row=dec(m,"480fbec1"); self.assertEqual(row.op,"movsx")
                mach=m.Machine(None); mach.regs[1]=0x80; mach.step(row)
                self.assertEqual(mach.regs[0],(1<<64)-128)
                row=dec(m,"480fbfc1"); self.assertEqual(row.op,"movsx")
                mach=m.Machine(None); mach.regs[1]=0x8000; mach.step(row)
                self.assertEqual(mach.regs[0],(1<<64)-32768)

if __name__ == "__main__":
    unittest.main()
