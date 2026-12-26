import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['risk_position_family115', 'risk_position_ratio115', 'twap_advance_115', 'twap_finish_115', 'twap_slice_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):

    def test_op(self):
        for name in MODULES:
            with self.subTest(name):
                m=importlib.import_module(name)
                for h,op,before,after in [("f8","clc",True,False),("f9","stc",False,True),("f5","cmc",False,True),("f5","cmc",True,False)]:
                    row=dec(m,h); self.assertEqual(row.op,op)
                    mach=m.Machine(None); mach.cf=before; mach.step(row); self.assertEqual(mach.cf,after)

if __name__ == "__main__":
    unittest.main()
