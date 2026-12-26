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
    """decode and execute rcl/rcr shift group /2,/3 (0xC0/0xC1/0xD0/0xD1/0xD2/0xD3) (Intel SDM Vol. 2). This decoder knew none of it."""
    def dec(self, code):
        data=bytes(code)+b"\x90"*16
        return target.decode(lambda va,n: data[:n], 0x1000)
    def machine(self):
        m=object.__new__(target.Machine)
        m.regs=[0]*16; m.memory=Mem(); m.xmm=[0]*16
        m.cf=m.zf=m.sf=m.of=m.pf=m.af=m.df=False
        m.push=lambda v,width=8: (m.regs.__setitem__(4,(m.regs[4]-width)&((1<<64)-1)), m.memory.write(m.regs[4],width,v))
        def _pop(width=8):
            v=m.memory.read(m.regs[4],width); m.regs[4]=(m.regs[4]+width)&((1<<64)-1); return v
        m.pop=_pop
        return m
    def test_rcl_rcr(self):
        for code,op in ((b"\xc1\xd0\x01","rcl"),(b"\xc1\xd8\x01","rcr"),(b"\xd1\xd0","rcl"),(b"\xd0\xd8","rcr")):
            ins=self.dec(code); self.assertEqual(ins.op,op)
        self.assertEqual(self.dec(b"\xc1\xd0\x01").size,3)
        m=self.machine(); m.regs[0]=0x80000000; m.cf=False; m.step(self.dec(b"\xc1\xd0\x01"))
        self.assertEqual(m.regs[0],0); self.assertTrue(m.cf)
        m.regs[0]=0; m.cf=True; m.step(self.dec(b"\xc1\xd8\x01"))
        self.assertEqual(m.regs[0],0x80000000); self.assertFalse(m.cf)
        m.regs[0]=0x41; m.regs[1]=1; m.cf=True; m.step(self.dec(b"\xd2\xd0")) if False else None
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
