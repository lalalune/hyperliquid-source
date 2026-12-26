import pathlib, struct, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import vault_withdraw_gate_115 as m
def dec(h):
    code=bytes.fromhex(h)+b"\x90"*16
    return m.decode(lambda va,n: code[va-0x1000:va-0x1000+n], 0x1000)
def f32(v): return struct.unpack("<I",struct.pack("<f",v))[0]
def f64(v): return struct.unpack("<Q",struct.pack("<d",v))[0]
class CvtTest(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(dec("0f5aca").op,"cvtps2pd")
        self.assertEqual(dec("660f5aca").op,"cvtpd2ps")
        self.assertEqual(dec("f30f5aca").op,"cvtss2sd")
        self.assertEqual(dec("f20f5aca").op,"cvtsd2ss")
        mach=m.Machine(None); mach.xmm[2]=f32(1.5)|(f32(-2.25)<<32); mach.xmm[1]=0xdead
        mach.step(dec("0f5aca")); self.assertEqual(mach.xmm[1],f64(1.5)|(f64(-2.25)<<64))
        mach=m.Machine(None); mach.xmm[2]=f64(1.5)|(f64(-2.25)<<64)
        mach.step(dec("660f5aca")); self.assertEqual(mach.xmm[1],f32(1.5)|(f32(-2.25)<<32))
        mach=m.Machine(None); mach.xmm[1]=0x1234<<64; mach.xmm[2]=f32(3.5)
        mach.step(dec("f30f5aca")); self.assertEqual(mach.xmm[1],(0x1234<<64)|f64(3.5))
        mach=m.Machine(None); mach.xmm[1]=(0x1234<<64)|0xffffffff; mach.xmm[2]=f64(-0.5)
        mach.step(dec("f20f5aca")); self.assertEqual(mach.xmm[1],(0x1234<<64)|f32(-0.5))
if __name__=="__main__": unittest.main()
