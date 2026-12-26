import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import staking_validator_nested_key115 as target
class Mem:
    def __init__(self): self.data={}; self.writes=[]
    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr+i,0) for i in range(count)),"little")
    def write(self, addr, count, value):
        value &= (1<<(8*count))-1; self.writes.append((addr,count,value))
        for i in range(count): self.data[addr+i]=(value>>(8*i))&0xFF
class T(unittest.TestCase):
    """decode and execute clc/stc/cmc (0xF8/0xF9/0xF5) (Intel SDM Vol. 2). This decoder knew none of it."""
    def dec(self, code):
        data=bytes(code)+b"\x90"*16
        return target.decode(lambda va,n: data[:n], 0x1000)
    def machine(self):
        m=object.__new__(target.Machine)
        m.regs=[0]*16; m.memory=Mem()
        m.cf=m.zf=m.sf=m.of=m.pf=m.af=False
        m.push=lambda v: (m.regs.__setitem__(4,(m.regs[4]-8)&((1<<64)-1)), m.memory.write(m.regs[4],8,v))
        m.pop=lambda: m.memory.read(m.regs[4],8)
        return m
    def test_stc(self):
        ins=self.dec(b"\xf9"); self.assertEqual(ins.op,"stc"); self.assertEqual(ins.size,1)
        m=self.machine(); m.step(ins); self.assertTrue(m.cf)
    def test_clc(self):
        ins=self.dec(b"\xf8"); self.assertEqual(ins.op,"clc"); self.assertEqual(ins.size,1)
        m=self.machine(); m.cf=True; m.step(ins); self.assertFalse(m.cf)
    def test_cmc(self):
        ins=self.dec(b"\xf5"); self.assertEqual(ins.op,"cmc"); self.assertEqual(ins.size,1)
        m=self.machine(); m.step(ins); self.assertTrue(m.cf); m.step(ins); self.assertFalse(m.cf)
    def test_other_flags_untouched(self):
        m=self.machine(); m.zf=True; m.sf=True; m.step(self.dec(b"\xf9"))
        self.assertTrue(m.cf); self.assertTrue(m.zf); self.assertTrue(m.sf)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
