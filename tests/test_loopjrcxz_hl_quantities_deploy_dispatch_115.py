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
    """decode and execute loop/loope/loopne/jrcxz (0xE0-0xE3) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_loop_decrements_and_branches(self):
        ins=self.dec(b"\xe2\xfe")
        self.assertEqual(ins.op,"loop"); self.assertEqual(ins.size,2); self.assertEqual(ins.target,0x1000)
        m=self.machine(); m.regs[1]=2
        self.assertEqual(m.step(ins),0x1000); self.assertEqual(m.regs[1],1)
        self.assertEqual(m.step(ins),0x1002); self.assertEqual(m.regs[1],0)
    def test_loope_loopne_zf(self):
        loope=self.dec(b"\xe1\x05"); loopne=self.dec(b"\xe0\x05")
        m=self.machine(); m.regs[1]=2; m.zf=True
        self.assertEqual(m.step(loope),0x1007)
        m.regs[1]=2; m.zf=False
        self.assertEqual(m.step(loope),0x1002)
        m.regs[1]=2; m.zf=False
        self.assertEqual(m.step(loopne),0x1007)
        m.regs[1]=2; m.zf=True
        self.assertEqual(m.step(loopne),0x1002)
    def test_jrcxz_no_decrement(self):
        ins=self.dec(b"\xe3\x05")
        self.assertEqual(ins.op,"jrcxz")
        m=self.machine(); m.regs[1]=0
        self.assertEqual(m.step(ins),0x1007); self.assertEqual(m.regs[1],0)
        m.regs[1]=1
        self.assertEqual(m.step(ins),0x1002); self.assertEqual(m.regs[1],1)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
