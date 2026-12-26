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
    """decode fxsave/fxrstor/ldmxcsr/stmxcsr/xsave/xrstor/xsaveopt/clflush/clflushopt/clwb (0F AE, 66 0F AE /6-/7) and execute mxcsr/cache forms (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_group15(self):
        m=self.machine(); m.xmm=[0]*16; m.regs[3]=0x2000
        m.memory.write(0x2000,4,0x7F80)
        ins=self.dec(bytes([0x0F,0xAE,0x13])); self.assertEqual(ins.op,"ldmxcsr")
        self.assertEqual(m.step(ins),ins.next); self.assertEqual(m.mxcsr,0x7F80)
        m.memory.write(0x2000,4,0)
        ins=self.dec(bytes([0x0F,0xAE,0x1B])); self.assertEqual(ins.op,"stmxcsr"); m.step(ins)
        self.assertEqual(m.memory.read(0x2000,4),0x7F80)
        ins=self.dec(bytes([0x0F,0xAE,0x3B])); self.assertEqual(ins.op,"clflush"); m.step(ins)
        ins=self.dec(bytes([0x66,0x0F,0xAE,0x33])); self.assertEqual(ins.op,"clflushopt"); m.step(ins)
        ins=self.dec(bytes([0x0F,0xAE,0x03])); self.assertEqual(ins.op,"fxsave")
        with self.assertRaises(target.Halt): m.step(ins)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
