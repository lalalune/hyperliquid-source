import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node_runtime_clap_arg_display_115 as target
class Mem:
    def __init__(self): self.data={}; self.writes=[]
    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr+i,0) for i in range(count)),"little")
    def write(self, addr, count, value):
        value &= (1<<(8*count))-1; self.writes.append((addr,count,value))
        for i in range(count): self.data[addr+i]=(value>>(8*i))&0xFF
class T(unittest.TestCase):
    """decode and execute string ops movs/cmps/stos/lods/scas (0xA4-0xAF) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_stringops(self):
        ins=self.dec(bytes([0xA4])); self.assertEqual(ins.op,"movs"); self.assertEqual(ins.size,1)
        m=self.machine(); m.regs[6]=0x3000; m.regs[7]=0x4000; m.memory.write(0x3000,1,0xAB)
        self.assertEqual(m.step(ins),ins.next); self.assertEqual(m.memory.read(0x4000,1),0xAB)
        self.assertEqual((m.regs[6],m.regs[7]),(0x3001,0x4001))
        stos=self.dec(bytes([0xAA])); m.regs[0]=0xCD; m.step(stos); self.assertEqual(m.memory.read(0x4001,1),0xCD); self.assertEqual(m.regs[7],0x4002)
        lods=self.dec(bytes([0xAC])); m.regs[0]=0x1200; m.regs[6]=0x3000; m.step(lods); self.assertEqual(m.regs[0],0x12AB); self.assertEqual(m.regs[6],0x3001)
        scas=self.dec(bytes([0xAE])); m.regs[7]=0x4000; m.step(scas); self.assertTrue(m.zf)
        cmps=self.dec(bytes([0xA6])); m.regs[6]=0x3000; m.regs[7]=0x4000; m.step(cmps); self.assertTrue(m.zf)
        m.df=True; m.regs[6]=0x3000; m.regs[7]=0x4000; m.step(ins); self.assertEqual((m.regs[6],m.regs[7]),(0x2FFF,0x3FFF))
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
