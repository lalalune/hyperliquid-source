import pathlib,sys,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import mid_market_order_builder_115 as mid_mod
import prune_user_states_115 as prune_mod
VA=0x1000; MODULES=(mid_mod,prune_mod)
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
class PacksswbMmTests(unittest.TestCase):
    def test_decode_forms_and_prefixes(self):
        for mod in MODULES:
            row=decode(mod,bytes.fromhex("0f63ca"))  # packsswb mm1,mm2
            self.assertEqual((row.op,row.width,row.size,row.a,row.b),("packsswbmm",8,3,("x",1),("x",2)))
            row=decode(mod,bytes.fromhex("0f6308"))  # packsswb mm1,[rax]
            self.assertEqual((row.op,row.width,row.a,row.b[0]),("packsswbmm",8,("x",1),"m"))
            for code in ("f30f63ca","f20f63ca"):
                with self.assertRaises(mod.EvidenceError): decode(mod,bytes.fromhex(code))
            row=decode(mod,bytes.fromhex("660f63ca"))  # XMM sibling unchanged
            self.assertEqual((row.op,row.width),("packsswb",16))
            row=decode(mod,bytes.fromhex("4c0f63ca"))  # REX.R does not extend MM reg
            self.assertEqual((row.a,row.b),(("x",1),("x",2)))
            row=decode(mod,bytes.fromhex("490f63ca"))  # REX.B does not extend MM rm
            self.assertEqual((row.a,row.b),(("x",1),("x",2)))
    def test_register_saturate_and_upper_cleared(self):
        for mod in MODULES:
            # dest words 0,127,128,-129 -> 00,7f,7f,80 (signed saturate);
            # src words -128,-1,1000,-1000 -> 80,ff,7f,80
            emu,_=run(mod,bytes.fromhex("0f63ca"),
                      xmm1=0xDEADBEEFCAFEBABEFF7F0080007F0000,
                      xmm2=0x1111111111111111FC1803E8FFFFFF80)
            self.assertEqual(emu.xmm[1],0x807FFF80807F7F00)
            self.assertTrue(all((emu.cf,emu.zf,emu.sf,emu.of,emu.pf)))
    def test_memory_source_reads_eight_bytes(self):
        for mod in MODULES:
            # dest words 10,-10,200,-200 -> 0a,f6,7f,80; mem words 1,2,3,4
            emu,_=run(mod,bytes.fromhex("0f6308"),regs={0:0x4001},
                      mem=[(0x4001,0x0004000300020001,8),(0x4009,0xFFFFFFFFFFFFFFFF,8)],
                      xmm1=0xDEADBEEFCAFEBABEFF3800C8FFF6000A)
            self.assertEqual(emu.xmm[1],0x04030201807FF60A)
            self.assertEqual(emu.memory.read(0x4009,8),0xFFFFFFFFFFFFFFFF)
            self.assertTrue(all((emu.cf,emu.zf,emu.sf,emu.of,emu.pf)))
            # XMM sibling still packs all sixteen word lanes.
            emu,_=run(mod,bytes.fromhex("660f63ca"),
                      xmm1=0x03E803E803E803E803E803E803E803E8,
                      xmm2=0xFC18FC18FC18FC18FC18FC18FC18FC18)
            self.assertEqual(emu.xmm[1],0x80808080808080807F7F7F7F7F7F7F7F)
if __name__=="__main__": unittest.main()
