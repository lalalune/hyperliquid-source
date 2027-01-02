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
def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
IDX = [((i * 7 + 3) & 63) | (0xFFC0 if i % 3 == 0 else 0) for i in range(32)]
T1 = [0x1000 + 0x101 * i for i in range(32)]
T2 = [0x8000 + 0x111 * i for i in range(32)]
def model(mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            idx = IDX[lane]
            out.append((T2 if idx >> 5 & 1 else T1)[idx & 31])
        else:
            out.append(0 if z else IDX[lane])
    return packw(out)
BASE = [98, 242, 221, 203, 125, 235]
class MaskedReg512AllLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 242, 221, 203, 125, 235],5,3,75), ([98, 242, 221, 75, 125, 235],5,3,67), ([98, 242, 253, 73, 125, 192],0,0,1), ([98, 82, 133, 207, 125, 255],15,15,255), ([98, 82, 189, 77, 125, 202],9,10,133), ([98, 114, 181, 202, 125, 199],8,7,154), ([98, 242, 141, 78, 125, 202],1,2,230), ([98, 82, 229, 204, 125, 245],14,13,60), ([98, 210, 197, 79, 125, 255],7,15,119), ([98, 114, 165, 201, 125, 225],12,1,185), ([98, 82, 253, 75, 125, 209],10,9,3), ([98, 210, 133, 205, 125, 208],2,8,253)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2w", ("x", a), ("x", b), 32, cc, 6))
                bad = []
                for idx, val in [(1,0xB2),(1,0xE2),(1,0xF1),(1,0xF3),(1,0xFA),(1,0xF6),(2,0xD9),(2,0xDC),(2,0xDE),(2,0xDF),(3,0x8B),(3,0xAB),(3,0xEB),(3,0xDB),(3,0xC3),(3,0xC8),(5,0x6B),(5,0xAB),(5,0x2B)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x3C3C3C3C]:
                        m = machine(mod, k={3: mask}, zmm={5: packw(IDX), 4: packw(T1), 3: packw(T2)})
                        m.step(dec(mod, [98, 242, 221, 203, 125, 235] if z else [98, 242, 221, 75, 125, 235]))
                        self.assertEqual(m.zmm[5], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[5], m.zmm[5] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[4], packw(T1))
                        self.assertEqual(m.zmm[3], packw(T2))
                m = machine(mod, k={7: 0xFFFFFFFF}, zmm={15: packw(IDX), 14: packw(T1), 13: packw(T2)})
                m.step(dec(mod, [98, 82, 141, 207, 125, 253])); self.assertEqual(m.zmm[15], model(0xFFFFFFFF, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: packw(IDX), 1: packw(T1), 2: packw(T2)})
                m.step(dec(mod, [98, 242, 245, 73, 125, 194]))
                self.assertEqual(m.zmm[0], model(0x55555555, 0))
    def test_alias_and_anchors(self):
        for mod in MODULES:
            # dest aliases table1: table read before write
            m = machine(mod, k={3: 0xFFFFFFFF}, zmm={5: packw(IDX), 3: packw(T2)})
            # table1 is zmm5 itself (= IDX words as table)
            m.step(dec(mod, [98, 242, 213, 203, 125, 235]))
            exp = packw([(T2 if IDX[i] >> 5 & 1 else IDX)[IDX[i] & 31] for i in range(32)])
            self.assertEqual(m.zmm[5], exp)
            # dest aliases table2
            m = machine(mod, k={3: 0xFFFFFFFF}, zmm={5: packw(IDX), 4: packw(T1)})
            m.step(dec(mod, [98, 242, 221, 203, 125, 237]))
            exp = packw([(IDX if IDX[i] >> 5 & 1 else T1)[IDX[i] & 31] for i in range(32)])
            self.assertEqual(m.zmm[5], exp)
            m = machine(mod, k={3: 0}, zmm={5: packw(IDX), 4: packw(T1), 3: packw(T2)})
            m.step(dec(mod, [98, 242, 221, 75, 125, 235])); self.assertEqual(m.zmm[5], packw(IDX))
            m = machine(mod, k={3: 0}, zmm={5: packw(IDX), 4: packw(T1), 3: packw(T2)})
            m.step(dec(mod, [98, 242, 221, 203, 125, 235])); self.assertEqual(m.zmm[5], 0)
            m = machine(mod, k={3: 1<<31}, zmm={5: packw(IDX), 4: packw(T1), 3: packw(T2)})
            m.step(dec(mod, [98, 242, 221, 203, 125, 235]))
            self.assertEqual(m.zmm[5], model(1<<31, 1))
            self.assertEqual(m.zmm[5] >> (16*31), (T2 if IDX[31] >> 5 & 1 else T1)[IDX[31] & 31])
if __name__ == "__main__": unittest.main()
