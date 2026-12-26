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
    """decode and execute shift r/m8 by CL (0xD2) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_d2shift(self):
        ins=self.dec(bytes([0xD2,0xE0])); self.assertEqual(ins.op,"shl"); self.assertEqual(ins.size,2); self.assertEqual(ins.width,1)
        m=self.machine(); m.regs[0]=0x1241; m.regs[1]=2
        self.assertEqual(m.step(ins),ins.next); self.assertEqual(m.regs[0],0x1204); self.assertTrue(m.cf)
        shr=self.dec(bytes([0xD2,0xE8])); self.assertEqual(shr.op,"shr"); m.regs[0]=0x41; m.regs[1]=2; m.step(shr)
        self.assertEqual(m.regs[0],0x10); self.assertFalse(m.cf)
        sar=self.dec(bytes([0xD2,0xF8])); self.assertEqual(sar.op,"sar"); m.regs[0]=0x80; m.regs[1]=2; m.step(sar)
        self.assertEqual(m.regs[0],0xE0)
        rol=self.dec(bytes([0xD2,0xC0])); self.assertEqual(rol.op,"rol"); m.regs[0]=0x81; m.regs[1]=2; m.step(rol)
        self.assertEqual(m.regs[0],0x06)
        m.regs[0]=0x41; m.regs[1]=34; m.step(ins); self.assertEqual(m.regs[0],0x04)
        with self.assertRaises(target.EvidenceError):
            self.dec(bytes([0xD2,0xD0]))
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
