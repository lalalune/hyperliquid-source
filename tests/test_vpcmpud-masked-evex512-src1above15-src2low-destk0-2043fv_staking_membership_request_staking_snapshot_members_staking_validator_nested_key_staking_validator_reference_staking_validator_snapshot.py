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
def pack32(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
A = [0, 1, 2147483648, 4294967295, 5, 5, 7, 2147483647, 0, 4294967295, 3, 100, 2147483648, 2, 9, 4294967294]
B = [0, 2, 2147483647, 4294967295, 5, 4, 7, 2147483648, 1, 0, 3, 99, 2147483648, 3, 9, 4294967295]
def model(imm, mask):
    out = 0
    for i in range(16):
        x, y = A[i], B[i]
        hit = (x == y, x < y, x <= y, False, x != y, x >= y, x > y, True)[imm]
        if hit and mask >> i & 1: out |= 1 << i
    return out
ALL = (1 << 16) - 1
ENC = {0: [98,243,125,65,30,192,0], 1: [98,243,85,66,30,196,1], 2: [98,211,21,67,30,193,2], 3: [98,211,13,66,30,196,3], 4: [98,211,93,68,30,192,4], 5: [98,211,117,69,30,198,5], 6: [98,211,53,70,30,195,6], 7: [98,211,5,71,30,199,7]}
SRC = {0: (16, 0, 1), 1: (21, 4, 2), 2: (29, 9, 3), 3: (30, 12, 2), 4: (20, 8, 4), 5: (17, 14, 5), 6: (25, 11, 6), 7: (31, 15, 7)}
class MaskedReg512DestK0Src1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, b, cc in [([98,243,85,66,30,196,1],4,850),([98,243,125,65,30,192,0],0,257),([98,211,5,71,30,199,7],15,4087),([98,211,21,67,30,193,2],9,1491),([98,211,117,69,30,198,5],14,2837),([98,211,93,68,30,192,4],8,2372),([98,211,53,70,30,195,6],11,3478),([98,211,13,66,30,196,3],12,2018)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcmpud", ("k", 0), ("x", b), 16, cc, 7))
                base = [98,243,85,66,30,196,1]
                bad = []
                for idx, val in [(1,115),(1,179),(1,227),(1,242),(1,241),(1,240),(1,247),(1,251),(2,213),(2,81),(2,84),(2,86),(2,87),(3,194),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,31),(4,29),(5,204),(5,132),(5,4),(6,8),(6,255)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in range(8):
                    s1, s2, aaa = SRC[imm]
                    for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0x0F0F]:
                        m = machine(mod, k={0: ALL, aaa: mask}, zmm={s1: pack32(A), s2: pack32(B)})
                        m.step(dec(mod, ENC[imm]))
                        self.assertEqual(m.k[0], model(imm, mask), (imm, hex(mask)))
                        self.assertEqual(m.k[aaa], mask)
    def test_anchors(self):
        for mod in MODULES:
            expected = [0x5459, 0xA182, 0xF5DB, 0, 0xABA6, 0x5E7D, 0x0A24, ALL]
            for imm in range(8):
                s1, s2, aaa = SRC[imm]
                m = machine(mod, k={0: ALL, aaa: ALL}, zmm={s1: pack32(A), s2: pack32(B)})
                m.step(dec(mod, ENC[imm])); self.assertEqual(m.k[0], expected[imm], imm)
            m = machine(mod, k={0: ALL, 2: 0}, zmm={21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, ENC[1])); self.assertEqual(m.k[0], 0)
            m = machine(mod, k={0: ALL, 2: 1 << 15}, zmm={21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, ENC[1])); self.assertEqual(m.k[0], 1 << 15)
            # unsigned: 0x80000000 > 0x7fffffff (lane 2), so lt clear, nle set
            self.assertFalse(model(1, ALL) >> 2 & 1); self.assertTrue(model(6, ALL) >> 2 & 1)
if __name__ == "__main__": unittest.main()
