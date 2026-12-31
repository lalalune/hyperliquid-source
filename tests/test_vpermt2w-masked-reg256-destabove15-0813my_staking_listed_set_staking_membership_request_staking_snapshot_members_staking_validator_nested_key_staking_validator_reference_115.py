import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
MODULES = [staking_listed_set115, staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, k=None, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out

T1 = [0x1000 + i for i in range(16)]
T2 = [0x2000 + i for i in range(16)]
IDX = [0, 1, 15, 16, 17, 31, 32, 0xFFFF, 0xFFE0, 30, 2, 18, 0x1234, 7, 23, 0x8005]
def model(t1, idx, t2, mask, z):
    table = t1 + t2; out = []
    for i in range(16):
        if mask >> i & 1: out.append(table[idx[i] & 31])
        elif z: out.append(0)
        else: out.append(t1[i])
    return packw(out)

class MaskedReg256DestAbove15Vpermt2w(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([0x62,0xE2,0xDD,0x2A,0x7D,0xCD],17,("x",5),4|2<<5),([0x62,0x22,0xDD,0xA7,0x7D,0xFD],31,("x",21),20|7<<5|1<<8),([0x62,0xE2,0xFD,0x29,0x7D,0xC1],16,("x",1),0|1<<5),([0x62,0xE2,0xDD,0xAA,0x7D,0xCD],17,("x",5),4|2<<5|1<<8),([0x62,0x82,0x85,0x22,0x7D,0xCF],17,("x",31),31|2<<5),([0x62,0x22,0xFD,0x23,0x7D,0xC1],24,("x",17),16|3<<5),([0x62,0x42,0xB5,0xAD,0x7D,0xCA],25,("x",10),9|5<<5|1<<8),([0x62,0xA2,0xF5,0x26,0x7D,0xE2],20,("x",18),17|6<<5)]
                for raw, a, b, cc in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2w", ("x", a), b, 32, cc, 6))
                base = [0x62,0xE2,0xDD,0x2A,0x7D,0xCD]; bad = []
                for idx, val in [(1,0xF2),(1,0xE3),(1,0xE1),(1,0xE0),(1,0xE6),(1,0xEA),(2,0x5D),(2,0xD9),(2,0xDC),(2,0xDE),(2,0xDF),(3,0x0A),(3,0x4A),(3,0x6A),(3,0x3A),(3,0x28),(4,0x7C),(4,0x7E),(4,0x00),(5,0x4D),(5,0x0D),(5,0x8D)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0,0xFFFF,0xAAAA,0x5555,0x8001,0x00FF,0xFF00,0x0F0F,0x1234]:
                    m = machine(mod, k={2:mask}, ymm={17:packw(T1)|(0xFF<<256),4:packw(IDX),5:packw(T2)})
                    m.step(dec(mod, [0x62,0xE2,0xDD,0x2A,0x7D,0xCD]))
                    self.assertEqual(m.zmm[17], model(T1,IDX,T2,mask,0), hex(mask))
                    self.assertEqual(m.xmm[17], model(T1,IDX,T2,mask,0) & ((1<<128)-1), hex(mask))
                    m = machine(mod, k={2:mask}, ymm={17:packw(T1)|(0xFF<<256),4:packw(IDX),5:packw(T2)})
                    m.step(dec(mod, [0x62,0xE2,0xDD,0xAA,0x7D,0xCD]))
                    self.assertEqual(m.zmm[17], model(T1,IDX,T2,mask,1), hex(mask))
                # dest alias index source: index read before write
                m = machine(mod, k={2:0xFFFF}, ymm={17:packw(IDX),5:packw(T2)})
                m.step(dec(mod, [0x62,0xE2,0xF5,0x22,0x7D,0xCD]))
                self.assertEqual(m.zmm[17], model(IDX,IDX,T2,0xFFFF,0))
                # dest alias second table
                m = machine(mod, k={2:0xAAAA}, ymm={17:packw(T1),4:packw(IDX)})
                m.step(dec(mod, [0x62,0xA2,0xDD,0x2A,0x7D,0xC9]))
                self.assertEqual(m.zmm[17], model(T1,IDX,T1,0xAAAA,0))
                # all three same register
                m = machine(mod, k={2:0x5555}, ymm={17:packw(IDX)})
                m.step(dec(mod, [0x62,0xA2,0xF5,0x22,0x7D,0xC9]))
                self.assertEqual(m.zmm[17], model(IDX,IDX,IDX,0x5555,0))
if __name__ == "__main__": unittest.main()
