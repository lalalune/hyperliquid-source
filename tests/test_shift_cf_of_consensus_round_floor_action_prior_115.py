import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import consensus_round_floor_115 as floor
import action_prior_key_wrapper_115 as prior

def run_floor(op, val, count, width=8):
    m=floor.Machine(None); m.regs[0]=val; m.cf=m.of=None
    m.step(floor.Insn(0,3,op,("r",0),("i",count),width=width)); return m

class ShiftFlags(unittest.TestCase):
    def test_floor_shl_cf_of(self):
        m=run_floor("shl",0x8000000000000000,1); self.assertTrue(m.cf); self.assertTrue(m.of)  # MSB res 0 xor CF1
        m=run_floor("shl",0x4000000000000000,1); self.assertFalse(m.cf); self.assertTrue(m.of) # res MSB1 xor CF0
        m=run_floor("shl",0xC000000000000000,2); self.assertTrue(m.cf)  # last out bit62
        m=run_floor("shl",0x80,1,width=1); self.assertTrue(m.cf); self.assertEqual(m.regs[0]&0xff,0)
    def test_floor_shr_sar_cf_of(self):
        m=run_floor("shr",0x8000000000000001,1); self.assertTrue(m.cf); self.assertTrue(m.of) # OF=orig MSB
        m=run_floor("shr",0x2,1); self.assertFalse(m.cf); self.assertFalse(m.of)
        m=run_floor("sar",0x8000000000000001,1); self.assertTrue(m.cf); self.assertFalse(m.of)
        m=run_floor("sar",0xFFFFFFFFFFFFFFFF,63); self.assertTrue(m.cf)
    def test_floor_count0_preserves(self):
        m=floor.Machine(None); m.regs[0]=5; m.cf=True; m.of=True; m.zf=True
        m.step(floor.Insn(0,3,"shl",("r",0),("i",0),width=8))
        self.assertEqual((m.regs[0],m.cf,m.of,m.zf),(5,True,True,True))
    def run_prior(self, code_bytes, rax, flags=None):
        code=prior.Code(code_bytes, {'address':0,'size':len(code_bytes),'offset':0})
        m=prior.Machine(code,{}); m.r[0]=rax; m.rip=0
        if flags: m.f.update(flags)
        m.step(); return m
    def test_prior_shl_cf_of(self):
        # c1 e0 01 = shl eax,1 ; 0x40000000 -> 0x80000000 CF0 OF1
        m=self.run_prior(bytes([0xc1,0xe0,0x01]),0x40000000)
        self.assertEqual(m.r[0]&0xffffffff,0x80000000); self.assertEqual(m.f['c'],0); self.assertEqual(m.f['o'],1)
        m=self.run_prior(bytes([0xc1,0xe0,0x01]),0x80000000)
        self.assertEqual(m.f['c'],1); self.assertEqual(m.f['o'],1)
    def test_prior_shl_count_masked_zero_preserves(self):
        # shl eax,32 masks to 0: value+flags preserved
        m=self.run_prior(bytes([0xc1,0xe0,0x20]),0x12345678,dict(z=1,s=1,c=1,o=1))
        self.assertEqual(m.r[0]&0xffffffff,0x12345678)
        self.assertEqual({k:m.f[k] for k in "zsco"},dict(z=1,s=1,c=1,o=1))
        # ...but the 32-bit write still zero-extends: upper half cleared
        m=self.run_prior(bytes([0xc1,0xe0,0x20]),0xDEADBEEF12345678,dict(z=1,s=1,c=1,o=1))
        self.assertEqual(m.r[0],0x0000000012345678)
        self.assertEqual({k:m.f[k] for k in "zsco"},dict(z=1,s=1,c=1,o=1))
        # shl eax,33 masks to 1
        m=self.run_prior(bytes([0xc1,0xe0,0x21]),0x40000000)
        self.assertEqual(m.r[0]&0xffffffff,0x80000000); self.assertEqual(m.f['o'],1)

if __name__=="__main__": unittest.main()
