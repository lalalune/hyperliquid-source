import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hl_quantities_deploy_dispatch_115 as target
class Mem:
    def __init__(self): self.data={}; self.writes=[]
    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr+i,0) for i in range(count)),"little")
    def write(self, addr, count, value):
        value &= (1<<(8*count))-1; self.writes.append((addr,count,value))
        for i in range(count): self.data[addr+i]=(value>>(8*i))&0xFF
class T(unittest.TestCase):
    """decode and execute movs (0xA4/0xA5) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_movs(self):
        ins=self.dec(bytes([0xA4])); self.assertEqual(ins.op,"movs"); self.assertEqual(ins.size,1)
        m=self.machine(); m.regs[6]=0x2000; m.regs[7]=0x3000; m.memory.write(0x2000,1,0x5A)
        self.assertEqual(m.step(ins),ins.next)
        self.assertEqual(m.memory.read(0x3000,1),0x5A)
        self.assertEqual((m.regs[6],m.regs[7]),(0x2001,0x3001))
        ins=self.dec(bytes([0xA5])); m.regs[6]=0x2004; m.regs[7]=0x3004
        m.memory.write(0x2004,4,0xDEADBEEF); m.df=True
        self.assertEqual(m.step(ins),ins.next)
        self.assertEqual(m.memory.read(0x3004,4),0xDEADBEEF)
        self.assertEqual((m.regs[6],m.regs[7]),(0x2000,0x3000))
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
