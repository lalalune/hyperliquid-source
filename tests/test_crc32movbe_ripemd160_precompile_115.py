import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import ripemd160_precompile_115 as target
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
    """decode and execute crc32/movbe (F2 0F 38 F0/F1, 0F 38 F0/F1) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_crc32movbe(self):
        m=self.machine(); m.xmm=[0]*16
        m.regs[0]=0; m.regs[1]=0x34333231
        ins=self.dec(bytes([0xF2,0x0F,0x38,0xF1,0xC1]))
        self.assertEqual(ins.op,"crc32"); self.assertEqual(m.step(ins),ins.next)
        self.assertEqual(m.regs[0],0xBE5DBF29)
        m.regs[3]=0x2000; m.memory.write(0x2000,4,0x11223344)
        ins=self.dec(bytes([0x0F,0x38,0xF0,0x03]))
        self.assertEqual(ins.op,"movbe"); m.step(ins)
        self.assertEqual(m.regs[0],0x44332211)
        m.regs[0]=0xAABBCCDD
        ins=self.dec(bytes([0x0F,0x38,0xF1,0x03])); m.step(ins)
        self.assertEqual(m.memory.read(0x2000,4),0xDDCCBBAA)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
