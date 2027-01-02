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
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
A = [0x8000, 0x7FFF, 0xFFFF, 0, 0x8001, 1, 0xFFFE, 0x4000] * 4
B = [0x8000, 0x8000, 0x7FFF, 0xFFFF, 0, 0xFFFF, 0x8000, 0xC000] * 4
def s16(v): return v - 0x10000 if v & 0x8000 else v
def model(a, b, mask, imm):
    out = 0
    for i in range(32):
        x, y = s16(a[i]), s16(b[i])
        hit = (x == y, x < y, x <= y, False, x != y, x >= y, x > y, True)[imm]
        if hit and mask >> i & 1: out |= 1 << i
    return out
ALL = (1 << 32) - 1
class MaskedReg512Src1Above15Src2LowDestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,243,221,67,63,212,0],2,('x',4),323),([98,243,221,67,63,212,1],2,('x',4),835),([98,243,221,67,63,212,2],2,('x',4),1347),([98,243,221,67,63,212,3],2,('x',4),1859),([98,243,221,67,63,212,4],2,('x',4),2371),([98,243,221,67,63,212,5],2,('x',4),2883),([98,243,221,67,63,212,6],2,('x',4),3395),([98,243,221,67,63,212,7],2,('x',4),3907),([98,243,253,71,63,200,5],1,('x',0),2823),([98,211,133,65,63,255,7],7,('x',15),4081),([98,211,213,69,63,217,2],3,('x',9),1365),([98,211,149,66,63,236,4],5,('x',12),2514),([98,211,245,70,63,224,1],4,('x',8),790),([98,243,189,68,63,247,6],6,('x',7),3460),([98,211,253,65,63,207,3],1,('x',15),1793),([98,243,133,71,63,248,0],7,('x',0),503)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcmpw", ("k", a), b, 32, cc, 7))
                base = [98,243,221,67,63,212,0]
                bad = []
                for idx, val in [(1,115),(1,179),(1,227),(1,242),(1,241),(1,251),(1,247),(2,93),(2,217),(2,220),(2,222),(2,223),(3,195),(3,3),(3,35),(3,99),(3,83),(3,75),(3,64),(4,62),(4,64),(4,0),(5,20),(5,84),(5,148),(5,196),(6,8),(6,248),(6,255)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in range(8):
                    for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, (1 << 31) | 1, 0xFF, 0xFF << 24]:
                        m = machine(mod, k={2: ALL, 3: mask}, zmm={20: pack(A), 4: pack(B)})
                        m.step(dec(mod, [98,243,221,67,63,212,imm]))
                        self.assertEqual(m.k[2], model(A, B, mask, imm), (imm, hex(mask)))
                m = machine(mod, k={1: 0x55555555, 7: ALL}, zmm={16: pack(A), 0: pack(B)})
                m.step(dec(mod, [98,243,253,71,63,200,5])); self.assertEqual(m.k[1], model(A, B, ALL, 5))
                m = machine(mod, k={7: ALL, 1: 0xAAAAAAAA}, zmm={31: pack(A), 15: pack(B)})
                m.step(dec(mod, [98,211,133,65,63,255,7])); self.assertEqual(m.k[7], 0xAAAAAAAA)
                m = machine(mod, k={3: ALL, 5: 0x0F0F0F0F}, zmm={21: pack(B), 9: pack(A)})
                m.step(dec(mod, [98,211,213,69,63,217,2])); self.assertEqual(m.k[3], model(B, A, 0x0F0F0F0F, 2))
                m = machine(mod, k={1: 0xAAAAAAAA}, zmm={16: pack(A), 15: pack(B)})
                m.step(dec(mod, [98,211,253,65,63,207,3])); self.assertEqual(m.k[1], 0)
                m = machine(mod, k={7: ALL}, zmm={31: pack(A), 0: pack(B)})
                m.step(dec(mod, [98,243,133,71,63,248,0])); self.assertEqual(m.k[7], model(A, B, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            # signed lt: -32768 < 32767 true, reverse false; eq on -1
            m = machine(mod, k={3: ALL}, zmm={20: pack([0x8000, 0x7FFF, 0xFFFF, 0] + [0] * 28), 4: pack([0x7FFF, 0x8000, 0xFFFF, 0] + [0] * 28)})
            m.step(dec(mod, [98,243,221,67,63,212,1])); self.assertEqual(m.k[2] & 0xF, 0b0001)
            m = machine(mod, k={3: ALL}, zmm={20: pack([0x8000, 0x7FFF, 0xFFFF, 0] + [0] * 28), 4: pack([0x7FFF, 0x8000, 0xFFFF, 0] + [0] * 28)})
            m.step(dec(mod, [98,243,221,67,63,212,0])); self.assertEqual(m.k[2] & 0xF, 0b1100)
            m = machine(mod, k={2: ALL, 3: ALL}, zmm={20: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,243,221,67,63,212,3])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: 0, 3: 0x12345678}, zmm={20: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,243,221,67,63,212,7])); self.assertEqual(m.k[2], 0x12345678)
            m = machine(mod, k={2: ALL, 3: 0}, zmm={20: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,243,221,67,63,212,7])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: 1 << 31}, zmm={20: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,243,221,67,63,212,7])); self.assertEqual(m.k[2], 1 << 31)
if __name__ == "__main__": unittest.main()
