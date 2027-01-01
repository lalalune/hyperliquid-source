import math, struct, sys, unittest
from fractions import Fraction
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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
def bits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
SRC = [4609434218613702656, 4612811918334230528, 13832806255468478464, 13836183955189006336, 4600427019358961664, 13827176755934265344, 4683220299150161609, 4517110426252607488]
OLD = [1229782938247303441, 2459565876494606882, 3689348814741910323, 4919131752989213764, 6148914691236517205, 7378697629483820646, 8608480567731124087, 9838263505978427528]
def rnd(v, imm):
    sign, exp, frac = v >> 63, v >> 52 & 0x7FF, v & ((1 << 52) - 1)
    if exp == 0x7FF:
        return v | (1 << 51) if frac else v
    x = Fraction(struct.unpack("<d", struct.pack("<Q", v))[0])
    if x == 0: return v
    scaled = x * (1 << (imm >> 4))
    mode = 0 if imm & 4 else imm & 3
    if mode == 0:
        lo = math.floor(scaled); diff = scaled - lo
        q = lo + 1 if diff > Fraction(1, 2) or (diff == Fraction(1, 2) and lo % 2) else lo
    elif mode == 1: q = math.floor(scaled)
    elif mode == 2: q = math.ceil(scaled)
    else: q = int(scaled)
    if q == 0: return sign << 63
    return bits(float(Fraction(q, 1 << (imm >> 4))))
def model(src, old, mask, z, imm):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(rnd(src[lane], imm))
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 64) - 1))
    return pack(out)
class MaskedReg512SrcAbove15Imm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 179, 253, 74, 9, 210, 0], 2, ('x', 18), 2, 7), ([98, 179, 253, 202, 9, 210, 1], 2, ('x', 18), 26, 7), ([98, 19, 253, 207, 9, 255, 2], 15, ('x', 31), 47, 7), ([98, 179, 253, 73, 9, 192, 3], 0, ('x', 16), 49, 7), ([98, 51, 253, 75, 9, 204, 4], 9, ('x', 20), 67, 7), ([98, 19, 253, 205, 9, 197, 16], 8, ('x', 29), 269, 7), ([98, 179, 253, 78, 9, 251, 17], 7, ('x', 19), 278, 7), ([98, 179, 253, 76, 9, 221, 18], 3, ('x', 21), 292, 7), ([98, 51, 253, 74, 9, 230, 19], 12, ('x', 22), 306, 7), ([98, 179, 253, 73, 9, 201, 255], 1, ('x', 17), 4081, 7), ([98, 147, 253, 73, 9, 232, 8], 5, ('x', 24), 129, 7), ([98, 51, 253, 79, 9, 208, 5], 10, ('x', 16), 87, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vrndscalepd", ("x", a), b, 8, cc, size))
                base = [98, 179, 253, 74, 9, 210, 0]
                bad = []
                for idx, val in [(1, 243), (1, 163), (1, 177), (1, 178), (1, 176), (1, 187), (1, 183), (2, 125), (2, 245), (2, 221), (2, 249), (2, 252), (2, 254), (2, 255), (3, 10), (3, 42), (3, 106), (3, 90), (3, 66), (3, 72), (4, 8), (4, 10), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, [98, 179, 253, 74, 9, 210, 0]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, [98, 179, 253, 202, 9, 210, 1]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1, 1), hex(mask))
                for imm in [2, 3, 4, 8, 0x10, 0x21, 0x32, 0xF3, 0xFF, 0x5C, 0xA1]:
                    raw = [98, 179, 253, 74, 9, 210, imm]
                    m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, 255, 0, imm), hex(imm))
                m = machine(mod, k={7: 255}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 19, 253, 207, 9, 255, 2]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 255, 1, 2))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 179, 253, 73, 9, 192, 3]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x55, 0, 3))
                m = machine(mod, k={5: 255}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 19, 253, 205, 9, 197, 16]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 255, 1, 16))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 179, 253, 74, 9, 210, 0]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes[0], bits(2.0))   # 1.5 ties to even
            self.assertEqual(lanes[1], bits(2.0))   # 2.5 ties to even
            self.assertEqual(lanes[2], bits(-2.0))  # -1.5 ties to even
            self.assertEqual(lanes[3], bits(-2.0))  # -2.5 ties to even
            self.assertEqual(lanes[4], bits(0.0))   # 0.375 to integer
            self.assertEqual(lanes[5], bits(-1.0))  # -0.625 to integer
            self.assertEqual(lanes[6], bits(123457.0))
            self.assertEqual(lanes[7], bits(0.0))   # 2^-20 to integer
            special = [0x7FF0000000000000, 0xFFF0000000000000, 0x7FF8000000000001, 0x7FF0000000000001, 0, 1 << 63, 1, 0x7E37E43C8800759C]
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 18: pack(special)})
            m.step(dec(mod, [98, 179, 253, 74, 9, 210, 0]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes[0], 0x7FF0000000000000)  # +Inf
            self.assertEqual(lanes[1], 0xFFF0000000000000)  # -Inf
            self.assertEqual(lanes[2], 0x7FF8000000000001)  # QNaN payload kept
            self.assertEqual(lanes[3], 0x7FF8000000000001)  # SNaN quieted
            self.assertEqual(lanes[4], 0)                   # +0
            self.assertEqual(lanes[5], 1 << 63)             # -0
            self.assertEqual(lanes[6], 0)                   # denormal to +0
            self.assertEqual(lanes[7], 0x7E37E43C8800759C)  # 1e300 unchanged
            self.assertEqual(m.zmm[2], model(special, OLD, 255, 0, 0))
            # M=2 fraction bits, floor: 0.375 -> 0.25, -0.625 -> -0.75
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 179, 253, 74, 9, 210, 0x21]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes[4], bits(0.25))
            self.assertEqual(lanes[5], bits(-0.75))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 179, 253, 74, 9, 210, 0])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 179, 253, 202, 9, 210, 1])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 128}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 179, 253, 74, 9, 210, 0]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), bits(0.0))
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
