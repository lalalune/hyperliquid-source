import pathlib,sys,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import twap_advance_115 as advance_mod
import twap_finish_115 as finish_mod
VA=0x1000; MODULES=(advance_mod,finish_mod)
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
class PcmpeqwMmTests(unittest.TestCase):
    def test_decode_forms_and_prefixes(self):
        for mod in MODULES:
            row=decode(mod,bytes.fromhex("0f75ca"))  # pcmpeqw mm1,mm2
            self.assertEqual((row.op,row.width,row.size,row.a,row.b),("pcmpeqwmm",8,3,("x",1),("x",2)))
            row=decode(mod,bytes.fromhex("0f750a"))  # pcmpeqw mm1,[rdx]
            self.assertEqual((row.op,row.width,row.a,row.b[0]),("pcmpeqwmm",8,("x",1),"m"))
            for code in ("f30f75ca","f20f75ca"):
                with self.assertRaises(mod.EvidenceError): decode(mod,bytes.fromhex(code))
            row=decode(mod,bytes.fromhex("660f75ca"))  # XMM sibling unchanged
            self.assertEqual((row.op,row.width),("pcmpeqw",16))
            row=decode(mod,bytes.fromhex("4c0f75ca"))  # REX.R does not extend MM reg
            self.assertEqual((row.a,row.b),(("x",1),("x",2)))
            row=decode(mod,bytes.fromhex("490f75ca"))  # REX.B does not extend MM rm
            self.assertEqual((row.a,row.b),(("x",1),("x",2)))
    def test_register_compare_and_upper_cleared(self):
        for mod in MODULES:
            # lanes equal, unequal, equal (0x8000), unequal
            emu,_=run(mod,bytes.fromhex("0f75ca"),
                      xmm1=0xDEADBEEFCAFEBABE0001800000020001,
                      xmm2=0x1111111111111111FFFF800000030001)
            self.assertEqual(emu.xmm[1],0x0000FFFF0000FFFF)
            self.assertTrue(all((emu.cf,emu.zf,emu.sf,emu.of,emu.pf)))
    def test_memory_source_reads_eight_bytes(self):
        for mod in MODULES:
            emu,_=run(mod,bytes.fromhex("0f750a"),regs={2:0x4001},
                      mem=[(0x4001,0x0004000300020001,8),(0x4009,0xFFFFFFFFFFFFFFFF,8)],
                      xmm1=0xDEADBEEFCAFEBABE0004000900020001)
            self.assertEqual(emu.xmm[1],0xFFFF0000FFFFFFFF)
            self.assertEqual(emu.memory.read(0x4009,8),0xFFFFFFFFFFFFFFFF)
            self.assertTrue(all((emu.cf,emu.zf,emu.sf,emu.of,emu.pf)))
            # XMM sibling still compares all eight lanes.
            emu,_=run(mod,bytes.fromhex("660f75ca"),
                      xmm1=0x00080007000600050004000300020001,
                      xmm2=0x00080009000600090004000900020009)
            self.assertEqual(emu.xmm[1],0xFFFF0000FFFF0000FFFF0000FFFF0000)
if __name__=="__main__": unittest.main()
