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
    """decode and execute pushf/popf (0x9C/0x9D) (Intel SDM Vol. 2). This decoder knew none of it."""
    def dec(self, code):
        data=bytes(code)+b"\x90"*16
        return target.decode(lambda va,n: data[:n], 0x1000)
    def machine(self):
        m=object.__new__(target.Machine)
        m.regs=[0]*16; m.memory=Mem()
        m.cf=m.zf=m.sf=m.of=m.pf=m.af=False
        m.push=lambda v: (m.regs.__setitem__(4,(m.regs[4]-8)&((1<<64)-1)), m.memory.write(m.regs[4],8,v))
        def _pop(width=8):
            v=m.memory.read(m.regs[4],width); m.regs[4]=(m.regs[4]+width)&((1<<64)-1); return v
        m.pop=_pop
        return m
    def test_pushf_popf_qword(self):
        ins=self.dec(b"\x9c"); self.assertEqual(ins.op,"pushf"); self.assertEqual(ins.size,1); self.assertEqual(ins.width,8)
        self.assertEqual(self.dec(b"\x9d").op,"popf")
        m=self.machine(); m.regs[4]=0x8000
        m.cf=m.pf=m.zf=m.of=True; m.sf=m.af=False
        m.step(ins)
        self.assertEqual(m.regs[4],0x7FF8)
        self.assertEqual(m.memory.read(0x7FF8,8),0x2|0x1|0x4|0x40|0x800)
        m.cf=m.pf=m.zf=m.of=False; m.sf=m.af=True
        m.step(self.dec(b"\x9d"))
        self.assertEqual(m.regs[4],0x8000)
        self.assertTrue(m.cf and m.pf and m.zf and m.of)
        self.assertFalse(m.sf); self.assertFalse(m.af)
    def test_pushf_popf_word(self):
        ins=self.dec(b"\x66\x9c"); self.assertEqual(ins.width,2); self.assertEqual(ins.size,2)
        m=self.machine(); m.regs[4]=0x8000; m.sf=True
        m.step(ins); self.assertEqual(m.regs[4],0x7FFE)
        self.assertEqual(m.memory.read(0x7FFE,2),0x2|0x80)
        m.sf=False; m.step(self.dec(b"\x66\x9d"))
        self.assertEqual(m.regs[4],0x8000); self.assertTrue(m.sf)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
