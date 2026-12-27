import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hl_quantities_deploy_dispatch_115 as target
class Mem:
    def __init__(self): self.data={}; self.writes=[]
    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr+i,0) for i in range(count)),"little")
    def bytes_at(self, addr, count):
        return bytes(self.data.get(addr+i,0) for i in range(count))
    def write(self, addr, count, value):
        value &= (1<<(8*count))-1; self.writes.append((addr,count,value))
        for i in range(count): self.data[addr+i]=(value>>(8*i))&0xFF
class T(unittest.TestCase):
    """decode and execute vgatherdps/vpgatherdd (VEX.128.66.0F38 92/90) (Intel SDM Vol. 2). This decoder knew none of it."""
    def dec(self, code):
        data=bytes(code)+b"\x90"*16
        return target.decode(lambda va,n: data[:n], 0x1000)
    def machine(self):
        m=object.__new__(target.Machine)
        m.regs=[0]*16; m.memory=Mem(); m.xmm=[0]*16
        m.cf=m.zf=m.sf=m.of=m.pf=m.af=False; m.intercepts={}; m.if_=True; m.df=False
        m.push=lambda v,width=8: (m.regs.__setitem__(4,(m.regs[4]-width)&((1<<64)-1)), m.memory.write(m.regs[4],width,v))
        def _pop(width=8):
            v=m.memory.read(m.regs[4],width); m.regs[4]=(m.regs[4]+width)&((1<<64)-1); return v
        m.pop=_pop
        return m
    def test_vgatherdps(self):
        m=self.machine(); m.xmm=[0]*16; m.regs[0]=0x3000
        for i,v in enumerate((100,200,300,400)): m.memory.write(0x3000+4*i,4,v)
        m.xmm[0]=9|(9<<32)|(9<<64)|(9<<96)
        m.xmm[1]=0x80000000|(0<<32)|(0xFFFFFFFF<<64)|(0<<96)
        m.xmm[2]=0|(1<<32)|(2<<64)|(3<<96)
        ins=self.dec(bytes([0xC4,0xE2,0x71,0x92,0x04,0x90])); self.assertEqual(ins.op,"vgatherdps")
        self.assertEqual(m.step(ins),ins.next)
        self.assertEqual(m.xmm[0],100|(9<<32)|(300<<64)|(9<<96))
        m.xmm[1]=0xFFFFFFFF|(0xFFFFFFFF<<32)|(0xFFFFFFFF<<64)|(0xFFFFFFFF<<96)
        ins=self.dec(bytes([0xC4,0xE2,0x71,0x90,0x04,0x90])); self.assertEqual(ins.op,"vpgatherdd")
        m.step(ins); self.assertEqual(m.xmm[0],100|(200<<32)|(300<<64)|(400<<96))
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
