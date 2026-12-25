import pathlib, struct, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import vault_withdraw_gate_115 as m
def dec(h):
    code=bytes.fromhex(h)+b"\x90"*16
    return m.decode(lambda va,n: code[va-0x1000:va-0x1000+n], 0x1000)
def f32(v): return struct.unpack("<I",struct.pack("<f",v))[0]
def f64(v): return struct.unpack("<Q",struct.pack("<d",v))[0]
class UcomissTest(unittest.TestCase):
    def run1(self,h,a,b):
        mach=m.Machine(None); mach.xmm[1]=a; mach.xmm[2]=b; mach.step(dec(h)); return mach
    def test_forms(self):
        self.assertEqual(dec("0f2eca").op,"ucomiss")
        self.assertEqual(dec("0f2fca").op,"comiss")
        self.assertEqual(dec("660f2fca").op,"comisd")
        mach=self.run1("0f2eca",f32(2.0),f32(1.0))
        self.assertFalse(mach.cf or mach.zf or mach.pf or mach.of or mach.sf)
        mach=self.run1("0f2fca",f32(1.0),f32(2.0)); self.assertTrue(mach.cf); self.assertFalse(mach.zf)
        mach=self.run1("0f2eca",f32(1.0),f32(1.0)); self.assertTrue(mach.zf); self.assertFalse(mach.cf)
        mach=self.run1("0f2eca",0x7fc00000,f32(1.0)); self.assertTrue(mach.zf and mach.pf and mach.cf)
        mach=self.run1("660f2fca",f64(1.0),f64(2.0)); self.assertTrue(mach.cf)
if __name__=="__main__": unittest.main()
