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
    """decode and execute enter (0xC8) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_enter_level0(self):
        ins=self.dec(b"\xc8\x20\x00\x00")
        self.assertEqual(ins.op,"enter"); self.assertEqual(ins.size,4)
        m=self.machine(); m.regs[4]=0x8000; m.regs[5]=0x7000  # RSP,RBP
        m.step(ins)
        self.assertEqual(m.memory.read(0x7FF8,8),0x7000)  # pushed RBP
        self.assertEqual(m.regs[5],0x7FF8); self.assertEqual(m.regs[4],0x7FF8-0x20)
    def test_enter_level_masked_and_zero_frame(self):
        ins=self.dec(b"\xc8\x00\x00\x20")  # level 0x20 & 0x1F == 0
        m=self.machine(); m.regs[4]=0x8000; m.regs[5]=0x7000
        m.step(ins); self.assertEqual(m.regs[5],0x7FF8); self.assertEqual(m.regs[4],0x7FF8)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
