import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
MODULES = [staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115]
MN = "vpxord"; OP = 0xEF; LANES = 16; BITS = 32
class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")
def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)
def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m
def enc(dest, s1, s2, aaa, z=0):
    p0 = (0 if dest & 8 else 0x80) | (0 if s2 & 16 else 0x40) | (0 if s2 & 8 else 0x20) | 0x01
    p1 = ((~s1 & 0xF) << 3) | 0x04 | 0x01
    p2 = (z << 7) | 0x40 | (0 if s1 & 16 else 8) | aaa
    return [0x62, p0, p1, p2, OP, 0xC0 | ((dest & 7) << 3) | (s2 & 7)]
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << BITS) - 1)) << (BITS * i)
    return out
MAXV = (1 << BITS) - 1
S1 = [(i * 37 + 11) & MAXV for i in range(LANES)]
S2 = [(i * 91 + 200) & MAXV for i in range(LANES)]
S1[0] = 0; S2[0] = MAXV; S1[1] = MAXV; S2[1] = MAXV
OLD = [(i * 53 + 7) & MAXV for i in range(LANES)]
def lane_op(a, b):
    return a ^ b if MN == "vpxord" else (a if a >= b else b)
def model(s1, s2, old, mask, z):
    return pack([lane_op(s1[i], s2[i]) if mask >> i & 1 else (0 if z else old[i]) for i in range(LANES)])
class T(unittest.TestCase):
    def test_decode(self):
        gnu = [([0x62,0xE1,0x55,0x4A,OP,0xCC],17,4,2,0,5),([0x62,0xE1,0x55,0xCA,OP,0xCC],17,4,2,1,5),
               ([0x62,0x21,0x5D,0xC7,OP,0xFC],31,20,7,1,20),([0x62,0xE1,0x7D,0x41,OP,0xC0],16,0,1,0,16)]
        cases = gnu + [(enc(d,s1,s2,a,z),d,s2,a,z,s1) for d,s1,s2,a,z in
                 [(17,5,31,2,0),(24,16,16,3,0),(25,9,9,5,1),(20,17,17,6,0),(30,28,28,4,0),(16,0,31,7,1),(31,31,0,1,0)]]
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw,d,s2,a,z,s1 in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op,r.a,r.b,r.width,r.cc,r.size),(MN,("x",d),("x",s2),64,a|(z<<3)|(s1<<4),6))
                base = enc(17,5,4,2)
                bad = []
                for idx,val in [(1,0xF1),(1,0xE0),(1,0xE2),(1,0xE3),(1,0xE9),(2,0xD5),(2,0x54),(2,0x56),(2,0x57),(2,0x51),(3,0x0A),(3,0x2A),(3,0x6A),(3,0x5A),(3,0x48),(4,OP^1),(4,0x00),(4,0xFF),(5,0x4C),(5,0x0C),(5,0x8C)]:
                    b=list(base); b[idx]=val; bad.append(b)
                bad.append([0x66]+base); bad.append([0x48]+base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        full = (1 << LANES) - 1
        masks = [0, full, full & 0xAAAAAAAAAAAAAAAA, full & 0x5555555555555555, 1 | (1 << (LANES-1)), full >> 2, full | (full << LANES)]
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in masks:
                    for z in (0,1):
                        m = machine(mod, k={2:mask}, zmm={17:pack(OLD)|(0xFF<<512),5:pack(S1),4:pack(S2)})
                        m.step(dec(mod, enc(17,5,4,2,z)))
                        self.assertEqual(m.zmm[17], model(S1,S2,OLD,mask,z), (hex(mask),z))
                        self.assertEqual(m.xmm[17], model(S1,S2,OLD,mask,z) & ((1<<128)-1))
                m = machine(mod, k={2:full>>1}, zmm={17:pack(S1)})
                m.step(dec(mod, enc(17,17,17,2)))
                self.assertEqual(m.zmm[17], model(S1,S1,S1,full>>1,0))
                m = machine(mod, k={7:full&0xF0F0F0F0F0F0F0F0}, zmm={31:pack(OLD),20:pack(S1)})
                m.step(dec(mod, enc(31,20,20,7,1)))
                self.assertEqual(m.zmm[31], model(S1,S1,OLD,full&0xF0F0F0F0F0F0F0F0,1))
if __name__ == "__main__": unittest.main()
