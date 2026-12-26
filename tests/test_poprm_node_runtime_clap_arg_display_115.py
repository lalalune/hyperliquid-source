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
    """decode and execute pop r/m (0x8F /0) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_pop_rm_memory_qword(self):
        ins=self.dec(b"\x8f\x00")
        self.assertEqual(ins.op,"pop"); self.assertEqual(ins.size,2)
        m=self.machine(); m.regs[4]=0x8000; m.regs[0]=0x9000
        m.memory.write(0x8000,8,0x1122334455667788)
        m.step(ins)
        self.assertEqual(m.memory.read(0x9000,8),0x1122334455667788)
        self.assertEqual(m.regs[4],0x8008)
    def test_pop_rm_register_and_word(self):
        m=self.machine(); m.regs[4]=0x8000
        m.memory.write(0x8000,8,0xAABBCCDD)
        m.step(self.dec(b"\x8f\xc0"))
        self.assertEqual(m.regs[0],0xAABBCCDD); self.assertEqual(m.regs[4],0x8008)
        m.regs[0]=0x9000; m.memory.write(0x9000,8,0xFFFFFFFFFFFFFFFF)
        m.regs[4]=0x8000; m.memory.write(0x8000,8,0x1234)
        ins=self.dec(b"\x66\x8f\x00"); self.assertEqual(ins.width,2)
        m.step(ins)
        self.assertEqual(m.memory.read(0x9000,2),0x1234)
        self.assertEqual(m.memory.read(0x9002,1),0xFF)
        self.assertEqual(m.regs[4],0x8002)
    def test_pop_rm_invalid_group(self):
        with self.assertRaises(Exception):
            self.dec(b"\x8f\xc8")
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
