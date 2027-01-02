import math, struct, sys, unittest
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
def fbits(v): return struct.unpack("<I", struct.pack("<f", v))[0]
def packf(vals):
    out = 0
    for i, v in enumerate(vals): out |= fbits(v) << (32 * i)
    return out
def packbits(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
A = [1.5, -2.25, 0.0, -0.0, float("inf"), float("-inf"), 3.0, 1e30, 1e-30, -7.5, 0.1, 123456.0, 2.0, -1.0, 6.25, 0.5]
E = [2.0, -1.5, 5.0, 5.0, -3.0, 1.0, 0.5, 10.0, -10.0, 3.9, -0.1, 0.0, float("inf"), float("-inf"), 1.0, -2.0]
OLD = [100.0 + i for i in range(16)]
def scalef(a, b):
    if math.isnan(a): return fbits(a) | 0x00400000
    if math.isnan(b): return fbits(b) | 0x00400000
    if a == 0.0 or math.isinf(a): return fbits(a)
    sign = fbits(a) & 0x80000000
    if math.isinf(b): return sign | (0x7F800000 if b > 0 else 0)
    exp = math.floor(b)
    if exp > 300: return sign | 0x7F800000
    if exp < -300: return sign
    try: return fbits(math.ldexp(a, exp))
    except OverflowError: return sign | 0x7F800000
def model(a, b, old, mask, z):
    return packbits([scalef(a[i], b[i]) if mask >> i & 1 else (0 if z else fbits(old[i])) for i in range(16)])
ALL = (1 << 16) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,85,67,44,228],20,('x',4),339),([98,226,85,195,44,228],20,('x',4),347),([98,226,125,65,44,192],16,('x',0),257),([98,66,5,199,44,255],31,('x',15),511),([98,66,21,69,44,201],25,('x',9),469),([98,194,117,194,44,214],18,('x',14),282),([98,194,29,70,44,251],23,('x',11),454),([98,98,13,68,44,218],27,('x',2),484),([98,226,61,67,44,207],17,('x',7),387),([98,66,125,65,44,240],30,('x',8),257),([98,194,45,71,44,221],19,('x',13),423),([98,98,109,66,44,229],28,('x',5),290)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vscalefps", ("x", a), b, 16, cc, 6))
                base = [98,226,85,67,44,228]
                bad = []
                for idx, val in [(1,242),(1,162),(1,224),(1,225),(1,227),(1,234),(2,213),(2,84),(2,86),(2,87),(2,81),(3,64),(3,3),(3,35),(3,99),(3,83),(3,75),(4,43),(4,45),(4,253),(4,60),(4,102),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x0F0F, 0xF0F0, 1, 1 << 15, 0x1234]:
                    m = machine(mod, k={3: mask}, zmm={20: packf(OLD), 21: packf(A), 4: packf(E)})
                    m.step(dec(mod, [98,226,85,67,44,228]))
                    self.assertEqual(m.zmm[20], model(A, E, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, E, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: packf(OLD), 21: packf(A), 4: packf(E)})
                    m.step(dec(mod, [98,226,85,195,44,228]))
                    self.assertEqual(m.zmm[20], model(A, E, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: packf(A), 15: packf(E)})
                m.step(dec(mod, [98,66,5,199,44,255])); self.assertEqual(m.zmm[31], model(A, E, A, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={30: packf(OLD), 16: packf(A), 8: packf(E)})
                m.step(dec(mod, [98,66,125,65,44,240])); self.assertEqual(m.zmm[30], model(A, E, OLD, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={25: packf(OLD), 29: packf(A), 9: packf(E)})
                m.step(dec(mod, [98,66,21,69,44,201])); self.assertEqual(m.zmm[25], model(A, E, OLD, 0xAAAA, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={20: packf(A), 4: packf(E)})
                m.step(dec(mod, [98,226,93,67,44,228])); self.assertEqual(m.zmm[20], model(A, E, A, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: packf(OLD), 21: packf(A), 4: packf(E)})
            m.step(dec(mod, [98,226,85,67,44,228]))
            lanes = [struct.unpack("<f", struct.pack("<I", (m.zmm[20] >> (32 * i)) & 0xFFFFFFFF))[0] for i in range(16)]
            self.assertEqual(lanes[0], 6.0)  # 1.5 * 2**2
            self.assertEqual(lanes[1], -0.5625)  # -2.25 * 2**floor(-1.5)
            self.assertEqual(lanes[2], 0.0); self.assertEqual(lanes[4], float("inf"))
            self.assertEqual(lanes[12], float("inf")); self.assertEqual(lanes[13], 0.0)
            self.assertEqual(m.zmm[20], model(A, E, OLD, ALL, 0))
            m = machine(mod, k={3: 0}, zmm={20: packf(OLD), 21: packf(A), 4: packf(E)})
            m.step(dec(mod, [98,226,85,67,44,228])); self.assertEqual(m.zmm[20], packf(OLD))
            m = machine(mod, k={3: 0}, zmm={20: packf(OLD), 21: packf(A), 4: packf(E)})
            m.step(dec(mod, [98,226,85,195,44,228])); self.assertEqual(m.zmm[20], 0)
            nan_a = [float("nan")] * 16
            m = machine(mod, k={3: ALL}, zmm={20: packf(OLD), 21: packf(nan_a), 4: packf(E)})
            m.step(dec(mod, [98,226,85,67,44,228]))
            self.assertTrue(all(((m.zmm[20] >> (32 * i)) & 0x7FC00000) == 0x7FC00000 for i in range(16)))
if __name__ == "__main__": unittest.main()
