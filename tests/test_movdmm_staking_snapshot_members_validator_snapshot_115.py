import pathlib,sys,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import staking_snapshot_members115 as members_mod
import staking_validator_snapshot115 as validator_mod
VA=0x1000; MODULES=(members_mod,validator_mod)
class Memory:
    def __init__(self): self.data={}
    def read(self,va,n): return int.from_bytes(bytes(self.data.get(va+i,0) for i in range(n)),"little")
    def write(self,va,n,val):
        for i in range(n): self.data[va+i]=(val>>(8*i))&0xFF
def decode(mod,code):
    blob=code.ljust(16,b"\x90"); return mod.decode(lambda va,n:blob[va-VA:va-VA+n],VA)
def run(mod,code,regs=None,mem=None):
    row=decode(mod,code); emu=mod.Machine.__new__(mod.Machine)
    emu.regs=[0]*16
    for i,v in (regs or {}).items(): emu.regs[i]=v
    emu.xmm=[0xA5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5]*16
    emu.xmm[1]=0x1234567890ABCDEF1122334455667788
    emu.memory=Memory()
    for va,val,n in (mem or []): emu.memory.write(va,n,val)
    emu.cf=emu.zf=emu.sf=emu.of=emu.pf=True
    emu.step(row); return emu,row
class MovdMmTests(unittest.TestCase):
    def test_decode_forms_and_prefixes(self):
        for mod in MODULES:
            row=decode(mod,bytes.fromhex("0f6ec8"))  # movd mm1,eax
            self.assertEqual((row.op,row.width,row.size,row.a,row.b),("movd",4,3,("x",1),("r",0)))
            row=decode(mod,bytes.fromhex("480f6ec8"))  # movq mm1,rax
            self.assertEqual((row.op,row.width,row.size),("movd",8,4))
            row=decode(mod,bytes.fromhex("0f7e0a"))  # movd [rdx],mm1
            self.assertEqual((row.op,row.width,row.a[0],row.b),("movdout",4,"m",("x",1)))
            row=decode(mod,bytes.fromhex("480f7ec8"))  # movq rax,mm1
            self.assertEqual((row.op,row.width,row.a,row.b),("movdout",8,("r",0),("x",1)))
            for code in ("f30f6ec8","f20f6ec8","f20f7ec8"):
                with self.assertRaises(mod.EvidenceError): decode(mod,bytes.fromhex(code))
            self.assertEqual(decode(mod,bytes.fromhex("660f6ec8")).op,"movd")  # XMM sibling
            self.assertEqual(decode(mod,bytes.fromhex("f30f7ec8")).op,"movq")  # F3 MOVQ XMM sibling
            row=decode(mod,bytes.fromhex("4c0f6ec8"))  # REX.R does not extend MM reg
            self.assertEqual(row.a,("x",1))
    def test_load_zero_extends_and_clears_upper(self):
        for mod in MODULES:
            emu,_=run(mod,bytes.fromhex("0f6ec8"),regs={0:0xDEADBEEF80000001})
            self.assertEqual(emu.xmm[1],0x80000001)
            emu,_=run(mod,bytes.fromhex("480f6ec8"),regs={0:0xDEADBEEF80000001})
            self.assertEqual(emu.xmm[1],0xDEADBEEF80000001)
            emu,_=run(mod,bytes.fromhex("0f6e0a"),regs={2:0x4001},mem=[(0x4001,0xAABBCCDD11223344,8)])
            self.assertEqual(emu.xmm[1],0x11223344)  # reads 4 bytes only
            self.assertTrue(all((emu.cf,emu.zf,emu.sf,emu.of,emu.pf)))
    def test_store_widths(self):
        for mod in MODULES:
            emu,_=run(mod,bytes.fromhex("0f7ec8"),regs={0:0xFFFFFFFFFFFFFFFF})
            self.assertEqual(emu.regs[0],0x55667788)  # 32-bit dest zero-extended
            emu,_=run(mod,bytes.fromhex("480f7ec8"))
            self.assertEqual(emu.regs[0],0x1122334455667788)
            emu,_=run(mod,bytes.fromhex("0f7e0a"),regs={2:0x4001},mem=[(0x4001,0xFFFFFFFFFFFFFFFF,8)])
            self.assertEqual(emu.memory.read(0x4001,8),0xFFFFFFFF55667788)  # 4 bytes only
            emu,_=run(mod,bytes.fromhex("480f7e0a"),regs={2:0x4001},mem=[(0x4001,0xFFFFFFFFFFFFFFFF,8)])
            self.assertEqual(emu.memory.read(0x4001,8),0x1122334455667788)
            self.assertTrue(all((emu.cf,emu.zf,emu.sf,emu.of,emu.pf)))
if __name__=="__main__": unittest.main()
