import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES=["bole_rate115","funding_rate115","vault_amount_helper115"]
def dec(m,h):
    code=bytes.fromhex(h)+b"\x90"*16
    return m.decode(lambda va,n: code[va-0x1000:va-0x1000+n], 0x1000)
class BtsTest(unittest.TestCase):
    def test_bts_register(self):
        for name in MODULES:
            with self.subTest(name):
                m=importlib.import_module(name)
                row=dec(m,"480fabca")  # bts rdx, rcx
                self.assertEqual(row.op,"btsr")
                mach=m.Machine(None); mach.regs[2]=0; mach.regs[1]=5; mach.step(row)
                self.assertEqual(mach.regs[2],1<<5); self.assertFalse(mach.cf)
                mach=m.Machine(None); mach.regs[2]=1<<5; mach.regs[1]=5; mach.step(row)
                self.assertEqual(mach.regs[2],1<<5); self.assertTrue(mach.cf)
                mach=m.Machine(None); mach.regs[2]=0; mach.regs[1]=69; mach.step(row)
                self.assertEqual(mach.regs[2],1<<5)
if __name__=="__main__": unittest.main()
