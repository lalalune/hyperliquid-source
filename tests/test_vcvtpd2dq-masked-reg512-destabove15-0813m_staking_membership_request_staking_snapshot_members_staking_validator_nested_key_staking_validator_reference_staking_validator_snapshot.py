import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
MODULES=[staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115]
class FakeMemory:
    def __init__(self): self.mem={}
    def write(self,addr,count,value):
        for i in range(count): self.mem[addr+i]=(value>>(8*i))&0xFF
    def read(self,addr,count):
        return int.from_bytes(bytes(self.mem.get(addr+i,0) for i in range(count)),"little")
def dec(mod,raw):
    data=bytes(raw).ljust(16,bytes([0x90]))
    return mod.decode(lambda va,n: data[va:va+n],0)
def machine(mod,k=None,zmm=None):
    m=mod.Machine.__new__(mod.Machine)
    m.regs=[0]*16; m.xmm=[0]*32; m.zmm=[0]*32; m.k=[0]*8
    m.memory=FakeMemory(); m.intercepts={}
    m.cf=m.zf=m.sf=m.of=m.pf=m.af=False
    for i,v in (zmm or {}).items():
        m.zmm[i]=v; m.xmm[i]=v&((1<<128)-1)
    for i,v in (k or {}).items(): m.k[i]=v
    return m
def pack_src(vals):
    out=0
    for i,v in enumerate(vals): out|=struct.unpack("<Q",struct.pack("<d",v))[0]<<(64*i)
    return out
def pack_dw(vals):
    out=0
    for i,v in enumerate(vals): out|=(v&0xFFFFFFFF)<<(32*i)
    return out
# .5 ties both parities, negatives, ordinary rounding
SRC=[0.5,1.5,2.5,-0.5,-1.5,-2.5,3.4,-3.6]
EXP=[0,2,2,0,-2,-2,3,-4]
# NaN, +-inf, huge, -2^31 exact, just under 2^31, tie past max, tie at min
SRC2=[float("nan"),float("inf"),float("-inf"),1e30,-2147483648.0,2147483647.0,2147483647.5,-2147483648.5]
EXP2=[0x80000000,0x80000000,0x80000000,0x80000000,0x80000000,2147483647,0x80000000,0x80000000]
OLD=[0x11111111,0x22222222,0x33333333,0x44444444,0x55555555,0x66666666,0x77777777,0x12345678]
def model(exp,old,mask,z):
    return pack_dw([exp[i] if mask>>i&1 else (0 if z else old[i]) for i in range(8)])
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw,a,b,cc,size in [([98, 225, 255, 74, 230, 204], 17, ('x', 4), 2, 6), ([98, 225, 255, 202, 230, 204], 17, ('x', 4), 10, 6), ([98, 33, 255, 207, 230, 252], 31, ('x', 20), 15, 6), ([98, 225, 255, 73, 230, 192], 16, ('x', 0), 1, 6), ([98, 129, 255, 74, 230, 207], 17, ('x', 31), 2, 6), ([98, 33, 255, 75, 230, 192], 24, ('x', 16), 3, 6), ([98, 65, 255, 205, 230, 201], 25, ('x', 9), 13, 6), ([98, 161, 255, 78, 230, 225], 20, ('x', 17), 6, 6), ([98, 161, 255, 74, 230, 201], 17, ('x', 17), 2, 6), ([98, 1, 255, 76, 230, 244], 30, ('x', 28), 4, 6)]:
                    r=dec(mod,raw)
                    self.assertEqual((r.op,r.a,r.b,r.width,r.cc,r.size),("vcvtpd2dq",("x",a),b,64,cc,size))
                base=[98, 225, 255, 74, 230, 204]; bad=[]
                for idx,val in [(1, 224), (1, 226), (1, 227), (1, 241), (2, 127), (2, 251), (2, 252), (2, 253), (2, 254), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 229), (4, 231), (4, 0), (4, 42), (5, 12), (5, 76), (5, 140)]:
                    bb=list(base); bb[idx]=val; bad.append(bb)
                bad.append([0x66]+base); bad.append([0x48]+base); bad.append([0xF2]+base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod,raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for src,exp in ((SRC,EXP),(SRC2,EXP2)):
                    for mask in [0,0xFF,0xAA,0x55,0x81,0x3C,0x1FF,0xFFFF]:
                        m=machine(mod,k={2:mask},zmm={17:pack_dw(OLD)|(0xDEADBEEF<<256),4:pack_src(src)})
                        m.step(dec(mod,[98, 225, 255, 74, 230, 204]))
                        self.assertEqual(m.zmm[17],model(exp,OLD,mask,0),hex(mask))
                        self.assertEqual(m.xmm[17],model(exp,OLD,mask,0)&((1<<128)-1),hex(mask))
                        m=machine(mod,k={2:mask},zmm={17:pack_dw(OLD)|(0xDEADBEEF<<256),4:pack_src(src)})
                        m.step(dec(mod,[98, 225, 255, 202, 230, 204]))
                        self.assertEqual(m.zmm[17],model(exp,OLD,mask,1),hex(mask))
                # aliasing dest=src=17, merging: old dwords are low 256 of packed source
                packed=pack_src(SRC); old_alias=[(packed>>(32*i))&0xFFFFFFFF for i in range(8)]
                m=machine(mod,k={2:0xB0},zmm={17:packed})
                m.step(dec(mod,[98, 161, 255, 74, 230, 201]))
                self.assertEqual(m.zmm[17],model(EXP,old_alias,0xB0,0))
                m=machine(mod,k={5:0xC3},zmm={25:pack_dw(OLD)|(1<<300),9:pack_src(SRC2)})
                m.step(dec(mod,[98, 65, 255, 205, 230, 201]))
                self.assertEqual(m.zmm[25],model(EXP2,OLD,0xC3,1))
                m=machine(mod,k={7:0xF0},zmm={31:pack_dw(OLD)|(1<<511),20:pack_src(SRC)})
                m.step(dec(mod,[98, 33, 255, 207, 230, 252]))
                self.assertEqual(m.zmm[31],model(EXP,OLD,0xF0,1))
if __name__=="__main__": unittest.main()
