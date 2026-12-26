import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import staking_membership_request115 as target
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
    """decode and execute fucompp/fcompp/fneni/fndisi/fnsetpm (DA E9, DE D9, DB E0/E1/E4) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_x87misc(self):
        m=self.machine(); m.xmm=[0]*16; m.st=[1.0,2.0,3.0]
        ins=self.dec(bytes([0xDA,0xE9])); self.assertEqual(ins.op,"fucompp")
        self.assertEqual(m.step(ins),ins.next)
        self.assertTrue(m.cf); self.assertFalse(m.zf); self.assertEqual(m.st,[3.0])
        m.st=[2.0,2.0]
        ins=self.dec(bytes([0xDE,0xD9])); self.assertEqual(ins.op,"fcompp"); m.step(ins)
        self.assertTrue(m.zf); self.assertEqual(m.st,[])
        ins=self.dec(bytes([0xDB,0xE0])); self.assertEqual(ins.op,"fneni"); m.step(ins)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
