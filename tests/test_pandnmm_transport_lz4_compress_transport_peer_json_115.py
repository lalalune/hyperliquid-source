import pathlib,sys,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import transport_lz4_compress_115 as lz4_mod
import transport_peer_json_115 as peer_mod
VA=0x1000; MODULES=(lz4_mod,peer_mod)
class Memory:
    def __init__(self): self.data={}
    def read(self,va,n): return int.from_bytes(bytes(self.data.get(va+i,0) for i in range(n)),"little")
    def write(self,va,n,val):
        for i in range(n): self.data[va+i]=(val>>(8*i))&0xFF
    def bytes_at(self,va,n): return bytes(self.data.get(va+i,0) for i in range(n))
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
class PandnMmTests(unittest.TestCase):
    def test_decode_forms_and_prefixes(self):
        for mod in MODULES:
            row=decode(mod,bytes.fromhex("0fdfca"))  # pandn mm1,mm2
            self.assertEqual((row.op,row.width,row.size,row.a,row.b),("pandnmm",8,3,("x",1),("x",2)))
            row=decode(mod,bytes.fromhex("0fdf0a"))  # pandn mm1,[rdx]
            self.assertEqual((row.op,row.width,row.a,row.b[0]),("pandnmm",8,("x",1),"m"))
            for code in ("f30fdfca","f20fdfca"):
                with self.assertRaises(mod.EvidenceError): decode(mod,bytes.fromhex(code))
            row=decode(mod,bytes.fromhex("660fdfca"))  # XMM sibling unchanged
            self.assertEqual((row.op,row.width),("pandn",16))
            row=decode(mod,bytes.fromhex("4c0fdfca"))  # REX.R does not extend MM reg
            self.assertEqual((row.a,row.b), (("x",1),("x",2)))
            row=decode(mod,bytes.fromhex("490fdfca"))  # REX.B does not extend MM rm
            self.assertEqual((row.a,row.b), (("x",1),("x",2)))
    def test_register_complement_and_upper_cleared(self):
        for mod in MODULES:
            # (~0x0F0F...F0F0) & 0xFFFF... = 0xF0F0...0F0F, upper cleared
            emu,_=run(mod,bytes.fromhex("0fdfca"),
                      xmm1=0xDEADBEEFCAFEBABE0F0F0F0F0F0F0F0F,
                      xmm2=0x1111111111111111FFFFFFFFFFFFFFFF)
            self.assertEqual(emu.xmm[1],0xF0F0F0F0F0F0F0F0)
            self.assertTrue(all((emu.cf,emu.zf,emu.sf,emu.of,emu.pf)))
            # source bits masked by destination ones: (~0xFF00..) & 0xFFFF.. = 0x00FF..
            emu,_=run(mod,bytes.fromhex("0fdfca"),
                      xmm1=0xFFFFFFFFFFFFFFFF00000000FFFFFFFF,
                      xmm2=0x0000000000000000FFFFFFFFFFFFFFFF)
            self.assertEqual(emu.xmm[1],0xFFFFFFFF00000000)
    def test_memory_source_reads_eight_bytes(self):
        for mod in MODULES:
            emu,_=run(mod,bytes.fromhex("0fdf0a"),regs={2:0x4001},
                      mem=[(0x4001,0xFFFFFFFFFFFFFFFF,16)],
                      xmm1=0xDEADBEEFCAFEBABEAAAAAAAAAAAAAAAA)
            self.assertEqual(emu.xmm[1],0x5555555555555555)
            self.assertEqual(emu.memory.read(0x4001,16),0xFFFFFFFFFFFFFFFF)
            self.assertTrue(all((emu.cf,emu.zf,emu.sf,emu.of,emu.pf)))
            # XMM sibling still complements all 128 bits.
            emu,_=run(mod,bytes.fromhex("660fdfca"),
                      xmm1=0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F,
                      xmm2=(1<<128)-1)
            self.assertEqual(emu.xmm[1],0xF0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0)
if __name__=="__main__": unittest.main()
