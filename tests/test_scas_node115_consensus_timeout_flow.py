import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node115_consensus_timeout_flow as target
class Mem:
    def __init__(self): self.data={}; self.writes=[]
    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr+i,0) for i in range(count)),"little")
    def write(self, addr, count, value):
        value &= (1<<(8*count))-1; self.writes.append((addr,count,value))
        for i in range(count): self.data[addr+i]=(value>>(8*i))&0xFF
class T(unittest.TestCase):
    """decode and execute scas (0xAE/0xAF) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_scas(self):
        ins=self.dec(bytes([0xAE])); self.assertEqual(ins.op,"scas"); self.assertEqual(ins.size,1)
        m=self.machine(); m.regs[0]=0x1234; m.regs[7]=0x2000; m.memory.write(0x2000,1,0x34)
        self.assertEqual(m.step(ins),ins.next)
        self.assertTrue(m.zf); self.assertFalse(m.cf); self.assertEqual(m.regs[7],0x2001)
        m.regs[0]=0x10; m.memory.write(0x2001,1,0x20)
        self.assertEqual(m.step(ins),ins.next)
        self.assertFalse(m.zf); self.assertTrue(m.cf); self.assertTrue(m.sf); self.assertEqual(m.regs[7],0x2002)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
