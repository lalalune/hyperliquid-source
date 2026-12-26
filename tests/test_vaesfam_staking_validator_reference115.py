import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import staking_validator_reference115 as target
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
    """decode and execute vaesenc/vaesenclast/vaesdec/vaesdeclast/vaesimc (VEX.128.66.0F38 DB-DF) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_vaesfam(self):
        m=self.machine(); m.xmm=[0]*16
        # FIPS-197 appendix B round 1: state after AddRoundKey, round key 1
        m.xmm[2]=0x2a6c7605a1697bd90215522d193de919
        m.xmm[1]=0x2a6c7605a1697bd90215522d193de919
        ins=self.dec(bytes([0xC4,0xE2,0x69,0xDC,0xD1]))
        self.assertEqual(ins.op,"vaesenc")
        self.assertEqual(m.step(ins),ins.next)
        # zero key vaesenclast of zero state is the sbox of zero shifted: 0x63 bytes
        m.xmm[2]=0; m.xmm[1]=0
        ins=self.dec(bytes([0xC4,0xE2,0x69,0xDD,0xD1]))
        self.assertEqual(ins.op,"vaesenclast"); m.step(ins)
        self.assertEqual(m.xmm[2],int.from_bytes(bytes([0x63]*16),"little"))
        m.xmm[2]=int.from_bytes(bytes([0x63]*16),"little"); m.xmm[1]=0
        ins=self.dec(bytes([0xC4,0xE2,0x69,0xDF,0xD1]))
        self.assertEqual(ins.op,"vaesdeclast"); m.step(ins)
        self.assertEqual(m.xmm[2],0)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
