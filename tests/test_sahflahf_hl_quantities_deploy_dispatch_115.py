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
    """decode and execute sahf/lahf (0x9E/0x9F) (Intel SDM Vol. 2). This decoder knew none of it."""
    def dec(self, code):
        data=bytes(code)+b"\x90"*16
        return target.decode(lambda va,n: data[:n], 0x1000)
    def machine(self):
        m=object.__new__(target.Machine)
        m.regs=[0]*16; m.memory=Mem()
        m.cf=m.zf=m.sf=m.of=m.pf=m.af=False
        m.push=lambda v: (m.regs.__setitem__(4,(m.regs[4]-8)&((1<<64)-1)), m.memory.write(m.regs[4],8,v))
        m.pop=lambda: m.memory.read(m.regs[4],8)
        return m
    def test_sahf(self):
        ins=self.dec(b"\x9e"); self.assertEqual(ins.op,"sahf"); self.assertEqual(ins.size,1)
        m=self.machine(); m.regs[0]=0xC500  # AH=11000101: SF,ZF,PF,CF set
        m.step(ins)
        self.assertTrue(m.sf); self.assertTrue(m.zf); self.assertFalse(m.af)
        self.assertTrue(m.pf); self.assertTrue(m.cf)
    def test_lahf(self):
        ins=self.dec(b"\x9f"); self.assertEqual(ins.op,"lahf"); self.assertEqual(ins.size,1)
        m=self.machine(); m.sf=True; m.pf=True; m.cf=True; m.regs[0]=0x1234
        m.step(ins); self.assertEqual(m.regs[0], 0x8734)  # SF|PF|bit1|CF, AL kept
    def test_roundtrip(self):
        m=self.machine(); m.zf=True; m.af=True
        m.step(self.dec(b"\x9f")); m.zf=False; m.af=False
        m.step(self.dec(b"\x9e")); self.assertTrue(m.zf); self.assertTrue(m.af)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
