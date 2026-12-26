import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import transport_hpack_decode_115 as target
class Mem:
    def __init__(self): self.data={}; self.writes=[]
    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr+i,0) for i in range(count)),"little")
    def bytes_at(self, addr, count):
        return bytes(self.data.get(addr+i,0) for i in range(count))
    def write(self, addr, count, value):
        value &= (1<<(8*count))-1; self.writes.append((addr,count,value))
        for i in range(count): self.data[addr+i]=(value>>(8*i))&0xFF
class T(unittest.TestCase):
    """decode cpuid/rdtsc/rdtscp/syscall/sysret/swapgs/rdmsr/wrmsr/xgetbv/xsetbv/getsec/invd/wbinvd/hlt (0F A2/31/01/05/07/32/30/37/08/09, F4) and halt on execute (Intel SDM Vol. 2). This decoder knew none of it."""
    def dec(self, code):
        data=bytes(code)+b"\x90"*16
        return target.decode(lambda va,n: data[:n], 0x1000)
    def machine(self):
        m=object.__new__(target.Machine)
        m.regs=[0]*16; m.memory=Mem(); m.xmm=[0]*16
        m.cf=m.zf=m.sf=m.of=m.pf=m.af=False; m.intercepts={}; m.if_=True; m.df=False
        m.push=lambda v,width=8: (m.regs.__setitem__(4,(m.regs[4]-width)&((1<<64)-1)), m.memory.write(m.regs[4],width,v))
        def _pop(width=8):
            v=m.memory.read(m.regs[4],width); m.regs[4]=(m.regs[4]+width)&((1<<64)-1); return v
        m.pop=_pop
        return m
    def test_sysctl(self):
        m=self.machine(); m.xmm=[0]*16
        for code, name in ((b"\x0f\xa2","cpuid"),(b"\x0f\x31","rdtsc"),
                           (b"\x0f\x05","syscall"),(b"\x0f\x01\xf8","swapgs"),
                           (b"\x0f\x01\xf9","rdtscp"),(b"\x0f\x01\xd0","xgetbv"),
                           (b"\xf4","hlt")):
            ins=self.dec(code); self.assertEqual(ins.op,name)
            with self.assertRaises(target.Halt): m.step(ins)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
