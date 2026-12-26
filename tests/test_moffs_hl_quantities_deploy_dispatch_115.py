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
    """decode and execute mov moffs (0xA0-0xA3) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_moffs_load_store_qword(self):
        load=self.dec(b"\x48\xa1\x00\x20\x00\x00\x00\x00\x00\x00")
        self.assertEqual(load.op,"mov"); self.assertEqual(load.size,10)
        m=self.machine(); m.memory.write(0x2000,8,0x1122334455667788)
        m.step(load); self.assertEqual(m.regs[0],0x1122334455667788)
        store=self.dec(b"\x48\xa3\x00\x30\x00\x00\x00\x00\x00\x00")
        m.step(store); self.assertEqual(m.memory.read(0x3000,8),0x1122334455667788)
    def test_moffs_byte_and_dword(self):
        m=self.machine(); m.memory.write(0x2000,8,0xAABBCCDD)
        m.regs[0]=0xFF00
        m.step(self.dec(b"\xa0\x00\x20\x00\x00\x00\x00\x00\x00"))
        self.assertEqual(m.regs[0],0xFFDD)
        m.step(self.dec(b"\xa1\x00\x20\x00\x00\x00\x00\x00\x00"))
        self.assertEqual(m.regs[0],0xAABBCCDD)
        m.regs[0]=0x1234
        m.step(self.dec(b"\xa2\x00\x40\x00\x00\x00\x00\x00\x00"))
        self.assertEqual(m.memory.read(0x4000,1),0x34)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
