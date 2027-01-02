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
def pack_bits(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
def fbits(v): return struct.unpack("<I", struct.pack("<f", v))[0]
def lanes_of(value): return [(value >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
# Exact anchors: powers of two, reciprocal exact in float32.
SRC = [fbits(v) for v in [1.0, 2.0, 4.0, 0.5, -2.0, -4.0, 8.0, 0.25, 16.0, -1.0, -0.5, 32.0, 0.125, -8.0, 64.0, -16.0]]
EXPECT = [fbits(v) for v in [1.0, 0.5, 0.25, 2.0, -0.5, -0.25, 0.125, 4.0, 0.0625, -1.0, -2.0, 0.03125, 8.0, -0.125, 0.015625, -0.0625]]
OLD = [0xC0200000 + i for i in range(16)]
def model(src, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            v = struct.unpack("<f", struct.pack("<I", src[lane]))[0]
            out.append(fbits(1.0 / v))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_bits(out)
ALL = (1 << 16) - 1
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,125,74,76,209],2,('x',17),2),([98,178,125,202,76,209],2,('x',17),10),([98,18,125,207,76,255],15,('x',31),15),([98,178,125,73,76,192],0,('x',16),1),([98,50,125,75,76,204],9,('x',20),3),([98,18,125,205,76,197],8,('x',29),13),([98,178,125,78,76,251],7,('x',19),6),([98,178,125,76,76,221],3,('x',21),4),([98,50,125,74,76,230],12,('x',22),2),([98,178,125,73,76,201],1,('x',17),1),([98,146,125,73,76,232],5,('x',24),1),([98,50,125,79,76,208],10,('x',16),7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vrcp14ps", ("x", a), b, 16, cc, 6))
                base = [98,178,125,74,76,209]
                bad = []
                for idx, val in [(1,177),(1,176),(1,179),(1,242),(1,162),(1,186),(2,253),(2,124),(2,126),(2,127),(2,109),(2,61),(3,106),(3,42),(3,10),(3,90),(3,66),(3,72),(4,75),(4,77),(4,0),(4,255),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_bits(OLD), 17: pack_bits(SRC)})
                    m.step(dec(mod, [98,178,125,74,76,209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_bits(OLD), 17: pack_bits(SRC)})
                    m.step(dec(mod, [98,178,125,202,76,209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_bits(OLD), 31: pack_bits(SRC)})
                m.step(dec(mod, [98,18,125,207,76,255])); self.assertEqual(m.zmm[15], pack_bits(EXPECT))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack_bits(OLD), 16: pack_bits(SRC)})
                m.step(dec(mod, [98,178,125,73,76,192])); self.assertEqual(m.zmm[0], model(SRC, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack_bits(OLD), 20: pack_bits(SRC)})
                m.step(dec(mod, [98,50,125,75,76,204])); self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_bits(OLD), 29: pack_bits(SRC)})
                m.step(dec(mod, [98,18,125,205,76,197])); self.assertEqual(m.zmm[8], pack_bits(EXPECT))
    def test_anchors_and_specials(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_bits(OLD), 17: pack_bits(SRC)})
            m.step(dec(mod, [98,178,125,74,76,209])); self.assertEqual(lanes_of(m.zmm[2]), EXPECT)
            m = machine(mod, k={2: 0}, zmm={2: pack_bits(OLD), 17: pack_bits(SRC)})
            m.step(dec(mod, [98,178,125,74,76,209])); self.assertEqual(m.zmm[2], pack_bits(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_bits(OLD), 17: pack_bits(SRC)})
            m.step(dec(mod, [98,178,125,202,76,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={2: pack_bits(OLD), 17: pack_bits(SRC)})
            m.step(dec(mod, [98,178,125,74,76,209]))
            self.assertEqual(lanes_of(m.zmm[2]), OLD[:15] + [EXPECT[15]])
            # zero/inf/NaN signs, sNaN quieted, tiny subnormal overflows to inf
            special = [0x00000000, 0x80000000, 0x7F800000, 0xFF800000, 0x7FC00000, 0xFFC00000, 0x7F800001, 0x00000001, 0x80000001] + SRC[9:]
            want = [0x7F800000, 0xFF800000, 0x00000000, 0x80000000, 0x7FC00000, 0xFFC00000, 0x7FC00001, 0x7F800000, 0xFF800000] + EXPECT[9:]
            m = machine(mod, k={2: ALL}, zmm={2: pack_bits(OLD), 17: pack_bits(special)})
            m.step(dec(mod, [98,178,125,74,76,209])); self.assertEqual(lanes_of(m.zmm[2]), want)
            # non-power-of-two: within 2^-14 relative error of exact reciprocal
            vals = [3.0, -7.0, 1.5, 10.0] + [1.0] * 12
            m = machine(mod, k={2: ALL}, zmm={2: pack_bits(OLD), 17: pack_bits([fbits(v) for v in vals])})
            m.step(dec(mod, [98,178,125,74,76,209]))
            for lane, v in enumerate(vals):
                got = struct.unpack("<f", struct.pack("<I", lanes_of(m.zmm[2])[lane]))[0]
                self.assertLessEqual(abs(got - 1.0 / v), abs(1.0 / v) * 2 ** -14)
if __name__ == "__main__": unittest.main()
