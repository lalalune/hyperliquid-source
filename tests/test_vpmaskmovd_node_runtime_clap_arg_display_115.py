import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node_runtime_clap_arg_display_115 as target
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
    """decode and execute vpmaskmovd load/store (VEX.128.66.0F38 8C/8E) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_vpmaskmovd(self):
        m=self.machine(); m.xmm=[0]*16; m.regs[0]=0x2000
        for i,v in enumerate((11,22,33,44)): m.memory.write(0x2000+4*i,4,v)
        m.xmm[1]=0x80000000|(0<<32)|(0xFFFFFFFF<<64)|(0<<96)
        ins=self.dec(bytes([0xC4,0xE2,0x71,0x8C,0x00])); self.assertEqual(ins.op,"vpmaskmovdload")
        self.assertEqual(m.step(ins),ins.next)
        self.assertEqual(m.xmm[0],11|(0<<32)|(33<<64)|(0<<96))
        for i,v in enumerate((1,2,3,4)): m.memory.write(0x2000+4*i,4,v)
        m.xmm[2]=55|(66<<32)|(77<<64)|(88<<96)
        ins=self.dec(bytes([0xC4,0xE2,0x69,0x8E,0x08])); self.assertEqual(ins.op,"vpmaskmovdstore")
        m.step(ins)
        self.assertEqual([m.memory.read(0x2000+4*i,4) for i in range(4)],[55,2,77,4])
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
