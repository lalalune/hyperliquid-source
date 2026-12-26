import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node_runtime_clap_arg_display_115 as target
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
    """decode and execute vpsllvd/vpsrlvd/vpsravd/vpsllvq/vpsrlvq (VEX.128.66.0F38 47/45/46) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_vpshiftvar(self):
        m=self.machine(); m.xmm=[0]*16
        m.xmm[1]=1|(2<<32)|(3<<64)|(4<<96); m.xmm[2]=1|(2<<32)|(3<<64)|(4<<96)
        ins=self.dec(bytes([0xC4,0xE2,0x71,0x47,0xC2])); self.assertEqual(ins.op,"vpsllvd")
        self.assertEqual(m.step(ins),ins.next)
        self.assertEqual(m.xmm[0],2|(8<<32)|(24<<64)|(64<<96))
        m.xmm[1]=16|(32<<32)|(64<<64)|(128<<96)
        ins=self.dec(bytes([0xC4,0xE2,0x71,0x45,0xC2])); m.step(ins)
        self.assertEqual(m.xmm[0],8|(8<<32)|(8<<64)|(8<<96))
        m.xmm[1]=(0xFFFFFFF0)|(0xFFFFFFE0<<32)
        m.xmm[2]=2|(3<<32)
        ins=self.dec(bytes([0xC4,0xE2,0x71,0x46,0xC2])); self.assertEqual(ins.op,"vpsravd")
        m.step(ins); self.assertEqual(m.xmm[0]&0xFFFFFFFF,0xFFFFFFFC)
        self.assertEqual((m.xmm[0]>>32)&0xFFFFFFFF,0xFFFFFFFC)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
