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
    """decode and execute psrldq/psllq/pslldq imm8 (66 0F 73 /3,/6,/7) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_dqshiftimm(self):
        m=self.machine(); m.xmm=[0]*16
        m.xmm[0]=0x0f0e0d0c0b0a09080706050403020100
        ins=self.dec(bytes([0x66,0x0F,0x73,0xD8,0x01])); self.assertEqual(ins.op,"psrldq")
        self.assertEqual(m.step(ins),ins.next)
        self.assertEqual(m.xmm[0],0x000f0e0d0c0b0a090807060504030201)
        ins=self.dec(bytes([0x66,0x0F,0x73,0xF8,0x02])); self.assertEqual(ins.op,"pslldq")
        m.step(ins); self.assertEqual(m.xmm[0],0x0e0d0c0b0a0908070605040302010000)
        m.xmm[0]=1|(3<<64)
        ins=self.dec(bytes([0x66,0x0F,0x73,0xF0,0x03])); self.assertEqual(ins.op,"psllq")
        m.step(ins); self.assertEqual(m.xmm[0],8|(24<<64))
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
