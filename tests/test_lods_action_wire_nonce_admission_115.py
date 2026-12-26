import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_nonce_admission_115 as target
class Mem:
    def __init__(self): self.data={}; self.writes=[]
    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr+i,0) for i in range(count)),"little")
    def write(self, addr, count, value):
        value &= (1<<(8*count))-1; self.writes.append((addr,count,value))
        for i in range(count): self.data[addr+i]=(value>>(8*i))&0xFF
class T(unittest.TestCase):
    """decode and execute lods (0xAC/0xAD) (Intel SDM Vol. 2). This decoder knew none of it."""
    def dec(self, code):
        data=bytes(code)+b"\x90"*16
        return target.decode(lambda va,n: data[:n], 0x1000)
    def machine(self):
        m=object.__new__(target.Machine)
        m.regs=[0]*16; m.memory=Mem()
        m.cf=m.zf=m.sf=m.of=m.pf=m.af=False; m.intercepts={}; m.if_=True; m.df=False
        m.push=lambda v: (m.regs.__setitem__(4,(m.regs[4]-8)&((1<<64)-1)), m.memory.write(m.regs[4],8,v))
        def _pop(width=8):
            v=m.memory.read(m.regs[4],width); m.regs[4]=(m.regs[4]+width)&((1<<64)-1); return v
        m.pop=_pop
        return m
    def test_lods(self):
        ins=self.dec(bytes([0xAC])); self.assertEqual(ins.op,"lods"); self.assertEqual(ins.size,1)
        m=self.machine(); m.regs[0]=0x1234; m.regs[6]=0x2000; m.memory.write(0x2000,1,0xAB)
        self.assertEqual(m.step(ins),ins.next)
        self.assertEqual(m.regs[0],0x12AB); self.assertEqual(m.regs[6],0x2001)
        ins=self.dec(bytes([0xAD])); m.regs[6]=0x2004; m.memory.write(0x2004,4,0xDEADBEEF); m.df=True
        self.assertEqual(m.step(ins),ins.next)
        self.assertEqual(m.regs[0],0xDEADBEEF); self.assertEqual(m.regs[6],0x2000)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
