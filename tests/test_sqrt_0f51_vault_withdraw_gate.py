import pathlib, struct, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import vault_withdraw_gate_115 as m
def dec(h):
    code=bytes.fromhex(h)+b"\x90"*16
    return m.decode(lambda va,n: code[va-0x1000:va-0x1000+n], 0x1000)
def f32(v): return struct.unpack("<I",struct.pack("<f",v))[0]
def f64(v): return struct.unpack("<Q",struct.pack("<d",v))[0]
class SqrtTest(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(dec("0f51ca").op,"sqrtps")
        self.assertEqual(dec("660f51ca").op,"sqrtpd")
        self.assertEqual(dec("f30f51ca").op,"sqrtss")
        self.assertEqual(dec("f20f51ca").op,"sqrtsd")
        mach=m.Machine(None); mach.xmm[2]=f32(4.0)|(f32(9.0)<<32)|(f32(16.0)<<64)|(f32(25.0)<<96)
        mach.step(dec("0f51ca"))
        self.assertEqual(mach.xmm[1],f32(2.0)|(f32(3.0)<<32)|(f32(4.0)<<64)|(f32(5.0)<<96))
        mach=m.Machine(None); mach.xmm[2]=f64(4.0)|(f64(9.0)<<64); mach.step(dec("660f51ca"))
        self.assertEqual(mach.xmm[1],f64(2.0)|(f64(3.0)<<64))
        mach=m.Machine(None); mach.xmm[1]=0x1234<<64; mach.xmm[2]=f32(16.0); mach.step(dec("f30f51ca"))
        self.assertEqual(mach.xmm[1],(0x1234<<64)|f32(4.0))
        mach=m.Machine(None); mach.xmm[1]=0x1234<<64; mach.xmm[2]=f64(16.0); mach.step(dec("f20f51ca"))
        self.assertEqual(mach.xmm[1],(0x1234<<64)|f64(4.0))
        mach=m.Machine(None); mach.xmm[2]=f32(-1.0); mach.step(dec("f30f51ca"))
        self.assertEqual(mach.xmm[1]&0xffffffff,0xffc00000)
if __name__=="__main__": unittest.main()
