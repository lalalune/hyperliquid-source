import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['risk_position_family115', 'risk_position_ratio115', 'oi_price_gate_115', 'oi_cap_predicate_115', 'oi_fold_scale_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):

    def test_op(self):
        for name in MODULES:
            with self.subTest(name):
                m=importlib.import_module(name)
                self.assertEqual(dec(m,"f20f38f0c1").op,"crc32")
                row=dec(m,"f20f38f1c1"); self.assertEqual(row.op,"crc32")
                mach=m.Machine(None); mach.regs[0]=0; mach.regs[1]=0x34333231; mach.step(row)
                self.assertNotEqual(mach.regs[0]&0xFFFFFFFF,0)
                mach2=m.Machine(None); mach2.regs[0]=0; mach2.regs[1]=0x34333231; mach2.step(row)
                self.assertEqual(mach.regs[0],mach2.regs[0])

if __name__ == "__main__":
    unittest.main()
