import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import vaults_transfer_wrappers_115 as target
class Mem:
    def __init__(self): self.data={}; self.writes=[]
    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr+i,0) for i in range(count)),"little")
    def write(self, addr, count, value):
        value &= (1<<(8*count))-1; self.writes.append((addr,count,value))
        for i in range(count): self.data[addr+i]=(value>>(8*i))&0xFF
class T(unittest.TestCase):
    """decode and execute shld by CL (0F A5) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_shldcl(self):
        ins=self.dec(bytes([0x0F,0xA5,0xC3])); self.assertEqual(ins.op,"shldcl"); self.assertEqual(ins.size,3)
        m=self.machine(); m.regs[3]=0x12345678; m.regs[0]=0x9ABCDEF0; m.regs[1]=8
        self.assertEqual(m.step(ins),ins.next); self.assertEqual(m.regs[3],0x3456789A); self.assertFalse(m.cf)
        m.regs[3]=0x80000000; m.regs[0]=0; m.regs[1]=1; m.step(ins)
        self.assertEqual(m.regs[3],0); self.assertTrue(m.cf); self.assertTrue(m.zf)
        wide=self.dec(bytes([0x48,0x0F,0xA5,0xC3])); m.regs[3]=0x1122334455667788; m.regs[0]=0x99AABBCCDDEEFF00; m.regs[1]=8; m.step(wide)
        self.assertEqual(m.regs[3],0x2233445566778899)
        m.regs[3]=0x12345678; m.regs[1]=0; m.step(ins); self.assertEqual(m.regs[3],0x12345678)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
