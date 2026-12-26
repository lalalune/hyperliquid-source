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
class PcmpgtdMmTests(unittest.TestCase):
    def test_decode_forms_and_prefixes(self):
        for mod in MODULES:
            row=decode(mod,bytes.fromhex("0f66ca"))  # pcmpgtd mm1,mm2
            self.assertEqual((row.op,row.width,row.size,row.a,row.b),("pcmpgtdmm",8,3,("x",1),("x",2)))
            row=decode(mod,bytes.fromhex("0f660a"))  # pcmpgtd mm1,[rdx]
            self.assertEqual((row.op,row.width,row.a,row.b[0]),("pcmpgtdmm",8,("x",1),"m"))
            for code in ("f30f66ca","f20f66ca"):
                with self.assertRaises(mod.EvidenceError): decode(mod,bytes.fromhex(code))
            row=decode(mod,bytes.fromhex("660f66ca"))  # XMM sibling unchanged
            self.assertEqual((row.op,row.width),("pcmpgtd",16))
            row=decode(mod,bytes.fromhex("4c0f66ca"))  # REX.R does not extend MM reg
            self.assertEqual((row.a,row.b),(("x",1),("x",2)))
            row=decode(mod,bytes.fromhex("490f66ca"))  # REX.B does not extend MM rm
            self.assertEqual((row.a,row.b),(("x",1),("x",2)))
    def test_register_signed_compare_and_upper_cleared(self):
        for mod in MODULES:
            # lanes: 5>3 true, -1>-2 true
            emu,_=run(mod,bytes.fromhex("0f66ca"),
                      xmm1=0xDEADBEEFCAFEBABEFFFFFFFF00000005,
                      xmm2=0x1111111111111111FFFFFFFE00000003)
            self.assertEqual(emu.xmm[1],0xFFFFFFFFFFFFFFFF)
            # lanes: -2147483648>1 false, 7>7 false
            emu,_=run(mod,bytes.fromhex("0f66ca"),
                      xmm1=0xDEADBEEFCAFEBABE0000000780000000,
                      xmm2=0x11111111111111110000000700000001)
            self.assertEqual(emu.xmm[1],0)
            self.assertTrue(all((emu.cf,emu.zf,emu.sf,emu.of,emu.pf)))
    def test_memory_source_reads_eight_bytes(self):
        for mod in MODULES:
            # lanes: 10>9 true, 100>101 false; bytes past 8 must not leak in
            emu,_=run(mod,bytes.fromhex("0f660a"),regs={2:0x4001},
                      mem=[(0x4001,0x0000006500000009,8),(0x4009,0xFFFFFFFFFFFFFFFF,8)],
                      xmm1=0xDEADBEEFCAFEBABE000000640000000A)
            self.assertEqual(emu.xmm[1],0x00000000FFFFFFFF)
            self.assertEqual(emu.memory.read(0x4009,8),0xFFFFFFFFFFFFFFFF)
            self.assertTrue(all((emu.cf,emu.zf,emu.sf,emu.of,emu.pf)))
            # XMM sibling still compares all four lanes.
            emu,_=run(mod,bytes.fromhex("660f66ca"),
                      xmm1=0x00000008000000070000000600000005,
                      xmm2=0x00000007000000070000000700000003)
            self.assertEqual(emu.xmm[1],0xFFFFFFFF0000000000000000FFFFFFFF)
if __name__=="__main__": unittest.main()
