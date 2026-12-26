import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import vaults_transfer_wrappers_115 as target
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
    """decode and execute clc/stc/cmc/cld/std/cli/sti/lahf/sahf/pushf/popf (F8/F9/F5/FC/FD/FA/FB/9F/9E/9C/9D) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_flagctl(self):
        m=self.machine(); m.xmm=[0]*16; m.regs[4]=0x4000
        ins=self.dec(b"\xf9"); self.assertEqual(ins.op,"stc")
        self.assertEqual(m.step(ins),ins.next); self.assertTrue(m.cf)
        ins=self.dec(b"\xf5"); self.assertEqual(ins.op,"cmc"); m.step(ins)
        self.assertFalse(m.cf)
        m.sf=True; m.zf=True; m.cf=True
        ins=self.dec(b"\x9f"); self.assertEqual(ins.op,"lahf"); m.step(ins)
        self.assertEqual(m.regs[0]>>8&0xFF,0xC3)
        m.regs[0]=0x0100; m.cf=False; m.sf=False; m.zf=False
        ins=self.dec(b"\x9e"); self.assertEqual(ins.op,"sahf"); m.step(ins)
        self.assertTrue(m.cf)
        ins=self.dec(b"\x9c"); self.assertEqual(ins.op,"pushf"); m.step(ins)
        self.assertEqual(m.regs[4],0x3FF8)
        m.cf=False
        ins=self.dec(b"\x9d"); self.assertEqual(ins.op,"popf"); m.step(ins)
        self.assertTrue(m.cf); self.assertEqual(m.regs[4],0x4000)
        ins=self.dec(b"\xfd"); self.assertEqual(ins.op,"std"); m.step(ins); self.assertTrue(m.df)
        ins=self.dec(b"\xfc"); m.step(ins); self.assertFalse(m.df)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
