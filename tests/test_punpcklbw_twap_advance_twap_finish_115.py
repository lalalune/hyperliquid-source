import pathlib,sys,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import twap_advance_115 as advance_mod
import twap_finish_115 as finish_mod
VA=0x1000; MODULES=(advance_mod,finish_mod)
class Memory:
    def __init__(self): self.data={}
    def read(self,va,n): return int.from_bytes(bytes(self.data.get(va+i,0) for i in range(n)),"little")
    def bytes_at(self,va,n): return bytes(self.data.get(va+i,0) for i in range(n))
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
class PunpcklbwTests(unittest.TestCase):
    def test_decode_forms_and_prefixes(self):
        for mod in MODULES:
            row=decode(mod,bytes.fromhex("660f60ca"))  # punpcklbw xmm1,xmm2
            self.assertEqual((row.op,row.width,row.size,row.a,row.b),("punpcklbw",16,4,("x",1),("x",2)))
            row=decode(mod,bytes.fromhex("660f600a"))  # punpcklbw xmm1,[rdx]
            self.assertEqual((row.op,row.width,row.a,row.b[0]),("punpcklbw",16,("x",1),"m"))
            for code in ("f30f60ca","f20f60ca"):
                with self.assertRaises(mod.EvidenceError): decode(mod,bytes.fromhex(code))
            row=decode(mod,bytes.fromhex("660f61ca"))  # punpcklwd sibling unchanged
            self.assertEqual((row.op,row.width),("punpcklwd",16))
    def test_register_interleaves_low_bytes(self):
        for mod in MODULES:
            emu,_=run(mod,bytes.fromhex("660f60ca"),
                      xmm1=0xFFFFFFFFFFFFFFFF0807060504030201,
                      xmm2=0xEEEEEEEEEEEEEEEEA8A7A6A5A4A3A2A1)
            self.assertEqual(emu.xmm[1],0xA808A707A606A505A404A303A202A101)
            self.assertTrue(all((emu.cf,emu.zf,emu.sf,emu.of,emu.pf)))
    def test_memory_source_interleaves_low_bytes(self):
        for mod in MODULES:
            emu,_=run(mod,bytes.fromhex("660f600a"),regs={2:0x4000},
                      mem=[(0x4000,0xDDDDDDDDDDDDDDDDB8B7B6B5B4B3B2B1,16)],
                      xmm1=0xFFFFFFFFFFFFFFFF0807060504030201)
            self.assertEqual(emu.xmm[1],0xB808B707B606B505B404B303B202B101)
            self.assertTrue(all((emu.cf,emu.zf,emu.sf,emu.of,emu.pf)))
            # punpcklwd sibling still interleaves low words.
            emu,_=run(mod,bytes.fromhex("660f61ca"),
                      xmm1=0x00000000000000000004000300020001,
                      xmm2=0x000000000000000000A400A300A200A1)
            self.assertEqual(emu.xmm[1],0x00A4000400A3000300A2000200A10001)
if __name__=="__main__": unittest.main()
