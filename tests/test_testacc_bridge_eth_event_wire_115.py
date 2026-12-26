import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import bridge_eth_event_wire_115 as target
class Mem:
    def __init__(self): self.data={}; self.writes=[]
    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr+i,0) for i in range(count)),"little")
    def write(self, addr, count, value):
        value &= (1<<(8*count))-1; self.writes.append((addr,count,value))
        for i in range(count): self.data[addr+i]=(value>>(8*i))&0xFF
class T(unittest.TestCase):
    """decode and execute test accumulator imm (0xA9) (Intel SDM Vol. 2). This decoder knew none of it."""
    def dec(self, code):
        data=bytes(code)+b"\x90"*16
        return target.decode(lambda va,n: data[:n], 0x1000)
    def machine(self):
        m=object.__new__(target.Machine)
        m.regs=[0]*16; m.memory=Mem()
        m.cf=m.zf=m.sf=m.of=m.pf=m.af=False; m.intercepts={}; m.if_=True; m.df=False
        m.push=lambda v,width=8: (m.regs.__setitem__(4,(m.regs[4]-width)&((1<<64)-1)), m.memory.write(m.regs[4],width,v))
        def _pop(width=8):
            v=m.memory.read(m.regs[4],width); m.regs[4]=(m.regs[4]+width)&((1<<64)-1); return v
        m.pop=_pop
        return m
    def test_testacc(self):
        ins=self.dec(bytes([0xA9,0x0F,0x00,0x00,0x00])); self.assertEqual(ins.op,"test"); self.assertEqual(ins.size,5)
        m=self.machine(); m.regs[0]=0xF0
        self.assertEqual(m.step(ins),ins.next); self.assertTrue(m.zf); self.assertFalse(m.cf); self.assertEqual(m.regs[0],0xF0)
        m.regs[0]=0xFF; m.step(ins); self.assertFalse(m.zf)
        wide=self.dec(bytes([0x48,0xA9,0xFF,0xFF,0xFF,0xFF])); self.assertEqual(wide.size,6)
        m.regs[0]=0xFFFFFFFF00000000; m.step(wide); self.assertFalse(m.zf)
        m.regs[0]=0; m.step(wide); self.assertTrue(m.zf)
        word=self.dec(bytes([0x66,0xA9,0x00,0x80])); self.assertEqual(word.size,4)
        m.regs[0]=0x8000; m.step(word); self.assertTrue(m.sf); self.assertFalse(m.zf)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
