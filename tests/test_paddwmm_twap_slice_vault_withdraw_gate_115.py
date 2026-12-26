import pathlib,sys,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import twap_slice_115 as slice_mod
import vault_withdraw_gate_115 as gate_mod
VA=0x1000; MODULES=(slice_mod,gate_mod)
DEST=0xFFFF800000000002
SRC=0xFFFF00018000FFFF
class Memory:
    def __init__(self): self.data={}
    def read(self,va,n): return int.from_bytes(bytes(self.data.get(va+i,0) for i in range(n)),"little")
    def write(self,va,n,val):
        for i in range(n): self.data[va+i]=(val>>(8*i))&0xFF
def decode(mod,code):
    blob=code.ljust(16,b"\x90"); return mod.decode(lambda va,n:blob[va-VA:va-VA+n],VA)
def run(mod,code,rdx=0,mem=None):
    row=decode(mod,code); emu=mod.Machine.__new__(mod.Machine)
    emu.regs=[0]*16; emu.regs[2]=rdx
    emu.xmm=[0xA5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5]*16
    emu.xmm[1]=DEST|0x1234567890ABCDEF<<64
    emu.xmm[2]=SRC|0x9999999999999999<<64
    emu.memory=Memory()
    for va,val in (mem or {}).items(): emu.memory.write(va,8,val)
    emu.cf=emu.zf=emu.sf=emu.of=emu.pf=True
    emu.step(row); return emu,row
class PaddwMmTests(unittest.TestCase):
    def test_decode_forms_and_prefixes(self):
        for mod in MODULES:
            row=decode(mod,bytes.fromhex("0ffdca"))  # paddw mm1,mm2
            self.assertEqual((row.op,row.width,row.size,row.a,row.b),("paddwmm",8,3,("x",1),("x",2)))
            row=decode(mod,bytes.fromhex("0ffd1a"))  # paddw mm3,[rdx]
            self.assertEqual((row.op,row.width,row.size,row.a,row.b[0]),("paddwmm",8,3,("x",3),"m"))
            for code in ("f30ffdca","f20ffdca",):
                with self.assertRaises(mod.EvidenceError): decode(mod,bytes.fromhex(code))
            self.assertEqual(decode(mod,bytes.fromhex("660ffdca")).op,"paddw")  # SSE2 sibling
            row=decode(mod,bytes.fromhex("490ffdca"))  # REX.R/B do not extend MM regs
            self.assertEqual((row.a,row.b),(("x",1),("x",2)))
    def test_register_add_wraps_per_word(self):
        for mod in MODULES:
            emu,_=run(mod,bytes.fromhex("0ffdca"))
            # lanes: 2+0xffff=1, 0+0x8000=0x8000, 0x8000+1=0x8001, 0xffff+0xffff=0xfffe
            self.assertEqual(emu.xmm[1]&((1<<64)-1),0xFFFE800180000001)
            self.assertEqual(emu.xmm[1]>>64,0x1234567890ABCDEF)  # upper untouched
            self.assertEqual(emu.xmm[2],SRC|0x9999999999999999<<64)  # source untouched
            self.assertTrue(all((emu.cf,emu.zf,emu.sf,emu.of,emu.pf)))  # flags untouched
    def test_memory_source_reads_eight_bytes(self):
        for mod in MODULES:
            emu,_=run(mod,bytes.fromhex("0ffd1a"),rdx=0x4001,mem={0x4001:SRC,0x4009:0xDEADBEEFDEADBEEF})
            # dest mm3 was A5.. pattern: each word 0xa5a5+src lane
            exp=sum((((0xA5A5+((SRC>>s)&0xFFFF))&0xFFFF)<<s) for s in range(0,64,16))
            self.assertEqual(emu.xmm[3]&((1<<64)-1),exp)
            self.assertEqual(emu.xmm[3]>>64,0xA5A5A5A5A5A5A5A5)
if __name__=="__main__": unittest.main()
