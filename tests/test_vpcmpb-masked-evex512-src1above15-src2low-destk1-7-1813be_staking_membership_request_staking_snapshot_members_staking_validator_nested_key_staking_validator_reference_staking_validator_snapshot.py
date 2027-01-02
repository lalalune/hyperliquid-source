import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
MODULES = [staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115]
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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
SRC1 = [0x80, 0x7F, 0xFF, 0, 0x81, 1, 0xFE, 0x40] * 8
SRC2 = [0x80, 0x80, 0x7F, 0xFF, 0, 0xFF, 0x80, 0xC0] * 8
def model(s1, s2, writemask, imm):
    out = 0
    for lane in range(64):
        a = s1[lane] - 256 if s1[lane] >= 128 else s1[lane]
        b = s2[lane] - 256 if s2[lane] >= 128 else s2[lane]
        bit = [a == b, a < b, a <= b, False, a != b, a >= b, a > b, True][imm]
        if bit and (writemask >> lane) & 1: out |= 1 << lane
    return out
FULL = (1 << 64) - 1
class MaskedReg512Src1Above15Src2LowDestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,243,93,67,63,212,0],2,('x',4),323),([98,243,125,65,63,200,1],1,('x',0),769),([98,211,5,71,63,255,7],7,('x',15),4087),([98,211,53,69,63,217,2],3,('x',9),1429),([98,211,21,69,63,238,3],5,('x',14),2005),([98,243,101,70,63,226,4],4,('x',2),2358),([98,211,77,66,63,243,5],6,('x',11),2914),([98,211,37,66,63,213,6],2,('x',13),3506),([98,211,125,71,63,200,7],1,('x',8),3847),([98,243,5,65,63,248,0],7,('x',0),497),([98,243,93,67,63,220,4],3,('x',4),2371)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcmpb", ("k", a), b, 64, cc, 7))
                base = [98,243,93,67,63,212,0]
                bad = []
                for idx, val in [(1,179),(1,115),(1,227),(1,251),(1,242),(1,241),(2,221),(2,89),(2,92),(2,94),(2,95),(3,195),(3,3),(3,35),(3,99),(3,83),(3,75),(3,64),(4,62),(4,0),(4,255),(5,84),(5,196),(5,20),(6,8),(6,255),(6,248)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in range(8):
                    for mask in [0, FULL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0x8000000000000001, 0x00000000000000FF, 0xFF00000000000000, 0x3C3C3C3C3C3C3C3C]:
                        m = machine(mod, k={2: FULL, 3: mask}, zmm={20: pack(SRC1), 4: pack(SRC2)})
                        m.step(dec(mod, [98,243,93,67,63,212,imm]))
                        self.assertEqual(m.k[2], model(SRC1, SRC2, mask, imm), (imm, hex(mask)))
                        self.assertEqual(m.k[3], mask)
                m = machine(mod, k={1: FULL}, zmm={16: pack(SRC1), 0: pack(SRC2)})
                m.step(dec(mod, [98,243,125,65,63,200,1])); self.assertEqual(m.k[1], model(SRC1, SRC2, FULL, 1))
                m = machine(mod, k={7: 0xAAAAAAAAAAAAAAAA}, zmm={31: pack(SRC1), 15: pack(SRC2)})
                m.step(dec(mod, [98,211,5,71,63,255,7])); self.assertEqual(m.k[7], model(SRC1, SRC2, 0xAAAAAAAAAAAAAAAA, 7))
                m = machine(mod, k={5: 0x5555555555555555}, zmm={25: pack(SRC1), 9: pack(SRC2)})
                m.step(dec(mod, [98,211,53,69,63,217,2])); self.assertEqual(m.k[3], model(SRC1, SRC2, 0x5555555555555555, 2))
                m = machine(mod, k={5: FULL}, zmm={29: pack(SRC2), 14: pack(SRC1)})
                m.step(dec(mod, [98,211,21,69,63,238,3])); self.assertEqual(m.k[5], model(SRC2, SRC1, FULL, 3))
                # dest equals writemask: writemask read before write
                m = machine(mod, k={3: 0xF0F0F0F0F0F0F0F0}, zmm={20: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [98,243,93,67,63,220,4])); self.assertEqual(m.k[3], model(SRC1, SRC2, 0xF0F0F0F0F0F0F0F0, 4))
                m = machine(mod, k={2: 0x0FF00FF00FF00FF0}, zmm={27: pack(SRC1), 13: pack(SRC2)})
                m.step(dec(mod, [98,211,37,66,63,213,6])); self.assertEqual(m.k[2], model(SRC1, SRC2, 0x0FF00FF00FF00FF0, 6))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: FULL}, zmm={20: pack([0x80]*64), 4: pack([0x7F]*64)})
            m.step(dec(mod, [98,243,93,67,63,212,1])); self.assertEqual(m.k[2], FULL)
            m = machine(mod, k={3: FULL}, zmm={20: pack([0x7F]*64), 4: pack([0x80]*64)})
            m.step(dec(mod, [98,243,93,67,63,212,1])); self.assertEqual(m.k[2], 0)
            for imm, want in [(0,FULL),(2,FULL),(4,0),(5,FULL),(6,0)]:
                m = machine(mod, k={3: FULL}, zmm={20: pack([0xFF]*64), 4: pack([0xFF]*64)})
                m.step(dec(mod, [98,243,93,67,63,212,imm])); self.assertEqual(m.k[2], want, imm)
            m = machine(mod, k={3: FULL}, zmm={20: pack([0]*64), 4: pack([0]*64)})
            m.step(dec(mod, [98,243,93,67,63,212,3])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={20: pack([0]*64), 4: pack([0xFF]*64)})
            m.step(dec(mod, [98,243,93,67,63,212,7])); self.assertEqual(m.k[2], 0xAAAAAAAAAAAAAAAA)
            m = machine(mod, k={2: FULL, 3: 0}, zmm={20: pack([0]*64), 4: pack([0]*64)})
            m.step(dec(mod, [98,243,93,67,63,212,7])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: FULL, 3: 1 << 63}, zmm={20: pack([0]*64), 4: pack([0]*64)})
            m.step(dec(mod, [98,243,93,67,63,212,7])); self.assertEqual(m.k[2], 1 << 63)
            self.assertEqual(model(SRC1, SRC2, FULL, 0) & 0xFF, 0b00000001)
            self.assertEqual(model(SRC1, SRC2, FULL, 1) & 0xFF, 0b00010100)
if __name__ == "__main__": unittest.main()
