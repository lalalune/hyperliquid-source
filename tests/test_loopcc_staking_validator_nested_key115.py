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
    """decode and execute loop/loope/loopne/jrcxz (0xE0-0xE3) (Intel SDM Vol. 2). This decoder knew none of it."""
    def dec(self, code):
        data=bytes(code)+b"\x90"*16
        return target.decode(lambda va,n: data[:n], 0x1000)
    def machine(self):
        m=object.__new__(target.Machine)
        m.regs=[0]*16; m.memory=Mem()
        m.cf=m.zf=m.sf=m.of=m.pf=m.af=False; m.intercepts={}; m.if_=True; m.df=False
        m.push=lambda v,width=8: (m.regs.__setitem__(4,(m.regs[4]-width)&((1<<64)-1)), m.memory.write(m.regs[4],width,v))
        def _pop(width=8):
            v=m.memory.read(m.regs[4],width); m.regs[4]=(m.regs[4]+width)&((1<<64)-1); return v
        m.pop=_pop
        return m
    def test_loopcc(self):
        ins=self.dec(bytes([0xE2,0xFE])); self.assertEqual(ins.op,"loopcc"); self.assertEqual(ins.size,2); self.assertEqual(ins.target,0x1000)
        m=self.machine(); m.regs[1]=2; self.assertEqual(m.step(ins),0x1000); self.assertEqual(m.regs[1],1)
        self.assertEqual(m.step(ins),ins.next); self.assertEqual(m.regs[1],0)
        loope=self.dec(bytes([0xE1,0xFE])); m.regs[1]=2; m.zf=True; self.assertEqual(m.step(loope),0x1000)
        m.regs[1]=2; m.zf=False; self.assertEqual(m.step(loope),loope.next)
        loopne=self.dec(bytes([0xE0,0xFE])); m.regs[1]=2; m.zf=False; self.assertEqual(m.step(loopne),0x1000)
        jrcxz=self.dec(bytes([0xE3,0xFE])); m.regs[1]=0; self.assertEqual(m.step(jrcxz),0x1000); self.assertEqual(m.regs[1],0)
        m.regs[1]=5; self.assertEqual(m.step(jrcxz),jrcxz.next); self.assertEqual(m.regs[1],5)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
