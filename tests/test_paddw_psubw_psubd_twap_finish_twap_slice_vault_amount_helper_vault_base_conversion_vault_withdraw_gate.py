import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['twap_finish_115', 'twap_slice_115', 'vault_amount_helper115', 'vault_base_conversion115', 'vault_withdraw_gate_115']
def dec(m, hexcode):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
def lanes(a,b,size,sign):
    mask=(1<<(8*size))-1
    return sum(((((a>>s)&mask)+sign*((b>>s)&mask))&mask)<<s for s in range(0,128,8*size))
class PaddPsubTest(unittest.TestCase):
    def test_forms(self):
        A=0x0001FFFF_80000002_12345678_9ABCDEF0
        B=0x00020001_7FFFFFFF_11111111_22222222
        for name in MODULES:
            with self.subTest(name):
                m=importlib.import_module(name)
                for hexcode,op,size,sign in [("660ffdca","paddw",2,1),("660ff9ca","psubw",2,-1),("660ffaca","psubd",4,-1)]:
                    row=dec(m,hexcode); self.assertEqual(row.op,op)
                    mach=m.Machine(None); mach.xmm[1],mach.xmm[2]=A,B
                    mach.step(row)
                    self.assertEqual(mach.xmm[1],lanes(A,B,size,sign),op)
if __name__=="__main__":
    unittest.main()
