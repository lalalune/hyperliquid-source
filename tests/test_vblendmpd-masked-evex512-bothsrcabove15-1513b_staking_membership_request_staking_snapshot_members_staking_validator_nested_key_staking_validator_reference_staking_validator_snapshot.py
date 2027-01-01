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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
OLD = [81985529216486895, 1311768467463790336, 2541551405711093777, 3771334343958397218, 5001117282205700659, 6230900220453004100, 7460683158700307541, 8690466096947610982]
T1 = [4607182418800017408, 4679522591638094081, 4751862764476170754, 4824202937314247427, 4896543110152324100, 4968883282990400773, 5041223455828477446, 5113563628666554119]
T2 = [13830554455654793216, 13685874109978639870, 13541193764302486524, 13396513418626333178, 13251833072950179832, 13107152727274026486, 12962472381597873140, 12817792035921719794]
def model(t1, t2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(t2[lane])
        elif z: out.append(0)
        else: out.append(t1[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 66, 101, 210], 2, ('x', 18), 274, 6), ([98, 178, 245, 194, 101, 210], 2, ('x', 18), 282, 6), ([98, 50, 133, 199, 101, 248], 15, ('x', 16), 511, 6), ([98, 146, 253, 65, 101, 199], 0, ('x', 31), 257, 6), ([98, 50, 181, 67, 101, 204], 9, ('x', 20), 403, 6), ([98, 18, 221, 197, 101, 197], 8, ('x', 29), 333, 6), ([98, 178, 157, 70, 101, 251], 7, ('x', 19), 454, 6), ([98, 178, 141, 68, 101, 221], 3, ('x', 21), 484, 6), ([98, 50, 229, 66, 101, 230], 12, ('x', 22), 306, 6), ([98, 178, 245, 65, 101, 201], 1, ('x', 17), 273, 6), ([98, 178, 253, 65, 101, 232], 5, ('x', 16), 257, 6), ([98, 18, 133, 71, 101, 215], 10, ('x', 31), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vblendmpd", ("x", a), b, 8, cc, size))
                base = [98, 178, 245, 66, 101, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 162), (1, 242), (1, 186), (1, 182), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 100), (4, 102), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 15, 1099511628031, 165]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(T1), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 245, 66, 101, 210]))
                    self.assertEqual(m.zmm[2], model(T1, T2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(T1, T2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(T1), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 245, 194, 101, 210]))
                    self.assertEqual(m.zmm[2], model(T1, T2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: (1 << 8) - 1}, zmm={15: pack(OLD), 31: pack(T1), 16: pack(T2)})
                m.step(dec(mod, [98, 50, 133, 199, 101, 248]))
                self.assertEqual(m.zmm[15], model(T1, T2, OLD, (1 << 8) - 1, 1))
                m = machine(mod, k={1: 0xA5}, zmm={0: pack(OLD), 16: pack(T1), 31: pack(T2)})
                m.step(dec(mod, [98, 146, 253, 65, 101, 199]))
                self.assertEqual(m.zmm[0], model(T1, T2, OLD, 0xA5, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 25: pack(T1), 20: pack(T2)})
                m.step(dec(mod, [98, 50, 181, 67, 101, 204]))
                self.assertEqual(m.zmm[9], model(T1, T2, OLD, 0xAA, 0))
                m = machine(mod, k={1: (1 << 8) - 1}, zmm={1: pack(T1), 17: pack(T1)})
                m.step(dec(mod, [98, 178, 245, 65, 101, 201]))
                self.assertEqual(m.zmm[1], model(T1, T1, OLD, (1 << 8) - 1, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0x0F}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 245, 66, 101, 210]))
            got = [(m.zmm[2] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(6)]
            self.assertEqual(got, [T2[0], T2[1], T2[2], T2[3], T1[4], T1[5]])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 245, 66, 101, 210]))
            self.assertEqual(m.zmm[2], pack(T1))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 245, 194, 101, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: (1 << 8) - 1}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 245, 194, 101, 210]))
            self.assertEqual(m.zmm[2], pack(T2))
if __name__ == "__main__": unittest.main()
