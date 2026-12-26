import pathlib,sys,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import vault_amount_helper115 as amount_mod
import vault_base_conversion115 as base_mod
VA=0x1000; MODULES=(amount_mod,base_mod)
class Memory:
    def __init__(self): self.data={}
    def read(self,va,n): return int.from_bytes(bytes(self.data.get(va+i,0) for i in range(n)),"little")
    def write(self,va,n,val):
        for i in range(n): self.data[va+i]=(val>>(8*i))&0xFF
def decode(mod,code):
    blob=code.ljust(16,b"\x90"); return mod.decode(lambda va,n:blob[va-VA:va-VA+n],VA)
def run(mod,code,regs=None,mem=None,xmm1=None,xmm2=None):
    row=decode(mod,code); emu=mod.Machine.__new__(mod.Machine)
    emu.regs=[0]*16
    for i,v in (regs or {}).items(): emu.regs[i]=v
    emu.xmm=[0xA5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5]*16
    if xmm1 is not None: emu.xmm[1]=xmm1
    if xmm2 is not None: emu.xmm[2]=xmm2
    emu.memory=Memory()
    for va,val,n in (mem or []): emu.memory.write(va,n,val)
    emu.cf=emu.zf=emu.sf=emu.of=emu.pf=True
    emu.step(row); return emu,row
class PsubwMmTests(unittest.TestCase):
    def test_decode_forms_and_prefixes(self):
        for mod in MODULES:
            row=decode(mod,bytes.fromhex("0ff9ca"))  # psubw mm1,mm2
            self.assertEqual((row.op,row.width,row.size,row.a,row.b),("psubwmm",8,3,("x",1),("x",2)))
            row=decode(mod,bytes.fromhex("0ff90a"))  # psubw mm1,[rdx]
            self.assertEqual((row.op,row.width,row.a,row.b[0]),("psubwmm",8,("x",1),"m"))
            for code in ("f30ff9ca","f20ff9ca"):
                with self.assertRaises(mod.EvidenceError): decode(mod,bytes.fromhex(code))
            row=decode(mod,bytes.fromhex("660ff9ca"))  # XMM sibling unchanged
            self.assertEqual((row.op,row.width),("psubw",16))
            row=decode(mod,bytes.fromhex("4c0ff9ca"))  # REX.R does not extend MM reg
            self.assertEqual((row.a,row.b),(("x",1),("x",2)))
            row=decode(mod,bytes.fromhex("490ff9ca"))  # REX.B does not extend MM rm
            self.assertEqual((row.a,row.b),(("x",1),("x",2)))
    def test_register_wrapping_and_upper_cleared(self):
        for mod in MODULES:
            # lanes: 0-1, 0x8000-1, 0x1234-0x1235, 0xffff-0
            emu,_=run(mod,bytes.fromhex("0ff9ca"),
                      xmm1=0xDEADBEEFCAFEBABEFFFF123480000000,
                      xmm2=0x11111111111111110000123500010001)
            self.assertEqual(emu.xmm[1],0xFFFF_FFFF_7FFF_FFFF)
            self.assertTrue(all((emu.cf,emu.zf,emu.sf,emu.of,emu.pf)))
    def test_memory_source_reads_eight_bytes(self):
        for mod in MODULES:
            emu,_=run(mod,bytes.fromhex("0ff90a"),regs={2:0x4001},
                      mem=[(0x4001,0xFFFFFFFFFFFFFFFF,16)],
                      xmm1=0xDEADBEEFCAFEBABE0001000200030004)
            self.assertEqual(emu.xmm[1],0x0002000300040005)
            self.assertEqual(emu.memory.read(0x4001,16),0xFFFFFFFFFFFFFFFF)
            self.assertTrue(all((emu.cf,emu.zf,emu.sf,emu.of,emu.pf)))
            # XMM sibling still computes all eight lanes.
            emu,_=run(mod,bytes.fromhex("660ff9ca"),
                      xmm1=0x00080007000600050004000300020001,
                      xmm2=0x00010001000100010001000100010001)
            self.assertEqual(emu.xmm[1],0x00070006000500040003000200010000)
if __name__=="__main__": unittest.main()
