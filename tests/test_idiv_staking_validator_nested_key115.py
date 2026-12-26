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
    """decode and execute idiv (0xF6/0xF7 /7) (Intel SDM Vol. 2). This decoder knew none of it."""
    def dec(self, code):
        data=bytes(code)+b"\x90"*16
        return target.decode(lambda va,n: data[:n], 0x1000)
    def machine(self):
        m=object.__new__(target.Machine)
        m.regs=[0]*16; m.memory=Mem(); m.xmm=[0]*16
        m.cf=m.zf=m.sf=m.of=m.pf=m.af=m.df=False
        m.push=lambda v,width=8: (m.regs.__setitem__(4,(m.regs[4]-width)&((1<<64)-1)), m.memory.write(m.regs[4],width,v))
        def _pop(width=8):
            v=m.memory.read(m.regs[4],width); m.regs[4]=(m.regs[4]+width)&((1<<64)-1); return v
        m.pop=_pop
        return m
    def test_idiv(self):
        for code,w in ((b"\xf7\xfb",4),(b"\xf6\xfb",1)):
            ins=self.dec(code); self.assertEqual(ins.op,"idiv"); self.assertEqual(ins.width,w); self.assertEqual(ins.size,2)
        m=self.machine(); m.regs[0]=(-100)&0xFFFFFFFF; m.regs[2]=0xFFFFFFFF; m.regs[3]=7
        m.step(self.dec(b"\xf7\xfb")); self.assertEqual(m.regs[0],(-14)&0xFFFFFFFF); self.assertEqual(m.regs[2],(-2)&0xFFFFFFFF)
        m=self.machine(); m.regs[0]=(-100)&0xFFFF; m.regs[3]=7
        m.step(self.dec(b"\xf6\xfb")); self.assertEqual(m.regs[0]&0xFFFF,0xFEF2)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
