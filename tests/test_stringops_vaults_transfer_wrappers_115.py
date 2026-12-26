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
    """decode and execute string ops movs/cmps/stos/lods/scas (0xA4-0xA7/0xAA-0xAF) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_string_ops(self):
        for code,op,w in ((b"\xa4","movs",1),(b"\xa5","movs",4),(b"\xa6","cmps",1),(b"\xaa","stos",1),(b"\xab","stos",4),(b"\xac","lods",1),(b"\xad","lods",4),(b"\xae","scas",1),(b"\xaf","scas",4)):
            ins=self.dec(code); self.assertEqual(ins.op,op); self.assertEqual(ins.width,w); self.assertEqual(ins.size,1)
        m=self.machine(); m.regs[6]=0x9000; m.regs[7]=0xA000; m.memory.write(0x9000,4,0xDEADBEEF)
        m.step(self.dec(b"\xa5")); self.assertEqual(m.memory.read(0xA000,4),0xDEADBEEF); self.assertEqual((m.regs[6],m.regs[7]),(0x9004,0xA004))
        m.regs[0]=0x41; m.step(self.dec(b"\xaa")); self.assertEqual(m.memory.read(0xA004,1),0x41); self.assertEqual(m.regs[7],0xA005)
        m.regs[6]=0x9000; m.step(self.dec(b"\xac")); self.assertEqual(m.regs[0]&0xFF,0xEF); self.assertEqual(m.regs[6],0x9001)
        m.regs[0]=0x41; m.regs[7]=0xA004; m.step(self.dec(b"\xae")); self.assertTrue(m.zf)
        m.regs[6]=0x9000; m.regs[7]=0xA000; m.step(self.dec(b"\xa7")); self.assertTrue(m.zf)
        m.df=True; m.regs[6]=0x9004; m.regs[7]=0xB004; m.step(self.dec(b"\xa4"))
        self.assertEqual((m.regs[6],m.regs[7]),(0x9003,0xB003))
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
