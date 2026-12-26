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
    """decode and execute xchg accumulator (0x91-0x97) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_xchgacc(self):
        ins=self.dec(bytes([0x91])); self.assertEqual(ins.op,"xchg"); self.assertEqual(ins.size,1)
        m=self.machine(); m.regs[0]=0xAAAAAAAA00000001; m.regs[1]=0xBBBBBBBB00000002
        self.assertEqual(m.step(ins),ins.next); self.assertEqual((m.regs[0],m.regs[1]),(2,1))
        wide=self.dec(bytes([0x48,0x93])); m.regs[0]=0x1122334455667788; m.regs[3]=0x99AABBCCDDEEFF00; m.step(wide)
        self.assertEqual((m.regs[0],m.regs[3]),(0x99AABBCCDDEEFF00,0x1122334455667788))
        ext=self.dec(bytes([0x49,0x92])); m.regs[0]=0x1111; m.regs[10]=0x2222; m.step(ext)
        self.assertEqual((m.regs[0],m.regs[10]),(0x2222,0x1111))
        word=self.dec(bytes([0x66,0x91])); m.regs[0]=0x11110001; m.regs[1]=0x22220002; m.step(word)
        self.assertEqual((m.regs[0],m.regs[1]),(0x11110002,0x22220001))
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
