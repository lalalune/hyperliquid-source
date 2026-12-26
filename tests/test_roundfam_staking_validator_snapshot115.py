import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import staking_validator_snapshot115 as target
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
    """decode and execute roundps/roundpd/roundss/roundsd imm8 (66 0F 3A 08/09/0A/0B) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_roundfam(self):
        import struct
        def pk(*vs): return sum(struct.unpack("<I",struct.pack("<f",v))[0]<<(32*i) for i,v in enumerate(vs))
        def d(v): return struct.unpack("<Q",struct.pack("<d",v))[0]
        m=self.machine(); m.xmm=[0]*16
        m.xmm[1]=pk(1.4,2.5,-1.5,3.6)
        ins=self.dec(bytes([0x66,0x0F,0x3A,0x08,0xC1,0x00]))
        self.assertEqual(ins.op,"roundps"); self.assertEqual(m.step(ins),ins.next)
        self.assertEqual(m.xmm[0],pk(1.0,2.0,-2.0,4.0))
        m.xmm[1]=d(1.9)|d(-1.1)<<64
        ins=self.dec(bytes([0x66,0x0F,0x3A,0x09,0xC1,0x01]))
        self.assertEqual(ins.op,"roundpd"); m.step(ins)
        self.assertEqual(m.xmm[0],d(1.0)|d(-2.0)<<64)
        m.xmm[0]=d(9.0)<<64; m.xmm[1]=d(2.1)
        ins=self.dec(bytes([0x66,0x0F,0x3A,0x0B,0xC1,0x02]))
        self.assertEqual(ins.op,"roundsd"); m.step(ins)
        self.assertEqual(m.xmm[0],d(3.0)|d(9.0)<<64)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
