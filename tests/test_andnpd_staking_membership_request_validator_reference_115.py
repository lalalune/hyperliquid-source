import pathlib,sys,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import staking_membership_request115 as membership_mod
import staking_validator_reference115 as reference_mod
VA=0x1000; MODULES=(membership_mod,reference_mod)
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
    emu.xmm=[0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F]*16
    emu.xmm[1]=0xFF00FF00FF00FF00FF00FF00FF00FF00
    emu.memory=Memory()
    for va,val,n in (mem or []): emu.memory.write(va,n,val)
    emu.cf=emu.zf=emu.sf=emu.of=emu.pf=True
    emu.step(row); return emu,row
class AndnpdTests(unittest.TestCase):
    def test_decode_forms_and_prefixes(self):
        for mod in MODULES:
            row=decode(mod,bytes.fromhex("660f55c1"))  # andnpd xmm0,xmm1
            self.assertEqual((row.op,row.width,row.size,row.a,row.b),("andnpd",16,4,("x",0),("x",1)))
            row=decode(mod,bytes.fromhex("660f5503"))  # andnpd xmm0,[rbx]
            self.assertEqual((row.op,row.a,row.b[0]),("andnpd",("x",0),"m"))
            row=decode(mod,bytes.fromhex("66440f5503"))  # andnpd xmm8,[rbx]
            self.assertEqual((row.op,row.size,row.a),("andnpd",5,("x",8)))
            for code in ("f30f55c1","f20f55c1","f3660f55c1","f2660f55c1"):
                with self.assertRaises(mod.EvidenceError): decode(mod,bytes.fromhex(code))
            self.assertEqual(decode(mod,bytes.fromhex("0f55c1")).op,"andnps")  # sibling
            self.assertEqual(decode(mod,bytes.fromhex("660f54c1")).op,"andpd")  # sibling
            self.assertEqual(decode(mod,bytes.fromhex("660f56c1")).op,"orpd")  # sibling
    def test_execute_register_and_memory(self):
        for mod in MODULES:
            emu,_=run(mod,bytes.fromhex("660f55c1"))
            # ~0x0F.. & 0xFF00.. = 0xF000.. per byte pair
            self.assertEqual(emu.xmm[0],0xF000F000F000F000F000F000F000F000)
            self.assertEqual(emu.xmm[1],0xFF00FF00FF00FF00FF00FF00FF00FF00)  # source intact
            emu,_=run(mod,bytes.fromhex("660f5503"),regs={3:0x4000},mem=[(0x4000,(1<<128)-1,16)])
            self.assertEqual(emu.xmm[0],0xF0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0)
            emu,_=run(mod,bytes.fromhex("660f55c0"))  # self-source: ~x & x = 0
            self.assertEqual(emu.xmm[0],0)
            self.assertTrue(all((emu.cf,emu.zf,emu.sf,emu.of,emu.pf)))  # flags untouched
if __name__=="__main__": unittest.main()
