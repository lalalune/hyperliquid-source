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
def run(mod,code,regs=None,mem=None):
    row=decode(mod,code); emu=mod.Machine.__new__(mod.Machine)
    emu.regs=[0]*16
    for i,v in (regs or {}).items(): emu.regs[i]=v
    emu.xmm=[0]*16; emu.memory=Memory()
    for va,val,n in (mem or []): emu.memory.write(va,n,val)
    emu.cf=emu.zf=emu.sf=emu.of=emu.pf=True
    emu.step(row); return emu,row
class MovdiriTests(unittest.TestCase):
    def test_decode_forms_and_prefixes(self):
        for mod in MODULES:
            row=decode(mod,bytes.fromhex("0f38f902"))  # movdiri [rdx],eax
            self.assertEqual((row.op,row.width,row.size,row.a,row.b),
                             ("movdiri",4,4,("m",2,None,1,0,False),("r",0)))
            row=decode(mod,bytes.fromhex("480f38f902"))  # movdiri [rdx],rax
            self.assertEqual((row.op,row.width,row.size),("movdiri",8,5))
            for code in ("660f38f902","f30f38f902","f20f38f902","0f38f9c2"):
                with self.assertRaises(mod.EvidenceError): decode(mod,bytes.fromhex(code))
            row=decode(mod,bytes.fromhex("8902"))  # plain mov store unchanged
            self.assertEqual((row.op,row.width,row.size),("mov",4,2))
    def test_dword_store_leaves_neighbours_and_flags(self):
        for mod in MODULES:
            emu,_=run(mod,bytes.fromhex("0f38f902"),
                      regs={0:0x1122334455667788,2:0x4000},
                      mem=[(0x4000,0xAAAAAAAAAAAAAAAA,8)])
            self.assertEqual(emu.memory.read(0x4000,8),0xAAAAAAAA55667788)
            self.assertTrue(all((emu.cf,emu.zf,emu.sf,emu.of,emu.pf)))
    def test_qword_store_with_displacement(self):
        for mod in MODULES:
            emu,_=run(mod,bytes.fromhex("480f38f94208"),  # movdiri [rdx+8],rax
                      regs={0:0x1122334455667788,2:0x4000},
                      mem=[(0x4000,0xAAAAAAAAAAAAAAAA,16)])
            self.assertEqual(emu.memory.read(0x4000,8),0xAAAAAAAAAAAAAAAA)
            self.assertEqual(emu.memory.read(0x4008,8),0x1122334455667788)
            self.assertTrue(all((emu.cf,emu.zf,emu.sf,emu.of,emu.pf)))
            # Plain mov store sibling still stores the low dword only.
            emu,_=run(mod,bytes.fromhex("8902"),
                      regs={0:0x1122334455667788,2:0x4000},
                      mem=[(0x4000,0xAAAAAAAAAAAAAAAA,8)])
            self.assertEqual(emu.memory.read(0x4000,8),0xAAAAAAAA55667788)
if __name__=="__main__": unittest.main()
