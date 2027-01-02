import struct, sys, unittest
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
def pack_d(vals):
    out = 0
    for i, v in enumerate(vals): out |= struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i)
    return out
def pack_bits(vals):
    out = 0
    for i, v in enumerate(vals): out |= v << (64 * i)
    return out
def unpack_d(value):
    return list(struct.unpack("<8d", value.to_bytes(64, "little")))
def unpack_bits(value):
    return [(value >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
SRC = [1.75, -2.375, 4.5, -0.625, 10.125, -7.875, 0.03125, -100.5]
SRCB = [0.375, -0.875, 3.25, -3.75, 17.0625, -1.5, 2.5, -0.125]
OLD = [100.5, -200.25, 300.75, -400.125, 500.5, -600.25, 700.75, -800.125]
def reduce_one(x, imm):
    mode = 0 if imm & 4 else imm & 3
    scaled = Fraction(x) * (1 << (imm >> 4))
    fl = scaled.numerator // scaled.denominator
    rem = scaled - fl
    if mode == 1: rnd = fl
    elif mode == 2: rnd = fl + (1 if rem else 0)
    elif mode == 3: rnd = fl + (1 if rem and scaled < 0 else 0)
    elif rem > Fraction(1, 2) or (rem == Fraction(1, 2) and fl & 1): rnd = fl + 1
    else: rnd = fl
    diff = Fraction(x) - Fraction(rnd, 1 << (imm >> 4))
    if diff == 0:
        return struct.unpack("<Q", struct.pack("<d", -0.0 if mode == 1 else 0.0))[0]
    return struct.unpack("<Q", struct.pack("<d", float(diff)))[0]
def model(src, old, mask, z, imm):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(reduce_one(src[lane], imm))
        elif z: out.append(0)
        else: out.append(struct.unpack("<Q", struct.pack("<d", old[lane]))[0])
    return pack_bits(out)
ALL = (1 << 8) - 1
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,179,253,74,86,209,16], 2, 17, 258), ([98,179,253,202,86,209,16], 2, 17, 266), ([98,19,253,207,86,255,255], 15, 31, 4095), ([98,179,253,73,86,192,0], 0, 16, 1), ([98,51,253,75,86,204,74], 9, 20, 1187), ([98,19,253,205,86,197,33], 8, 29, 541), ([98,179,253,78,86,251,2], 7, 19, 38), ([98,179,253,76,86,221,51], 3, 21, 820), ([98,51,253,74,86,230,20], 12, 22, 322), ([98,179,253,73,86,201,1], 1, 17, 17), ([98,147,253,73,86,232,243], 5, 24, 3889), ([98,51,253,79,86,208,8], 10, 16, 135)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vreducepd", ("x", a), ("x", b), 64, cc, 7))
                base = [98,179,253,74,86,209,16]
                bad = []
                for idx, val in [(1,243),(1,163),(1,178),(1,177),(1,191),(2,125),(2,245),(2,237),(2,249),(2,252),(3,72),(3,90),(3,10),(3,42),(3,106),(3,66),(4,87),(4,85),(4,0),(5,145),(5,81),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
                    m.step(dec(mod, [98,179,253,74,86,209,16]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0, 0x10), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0, 0x10) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
                    m.step(dec(mod, [98,179,253,202,86,209,16]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1, 0x10), hex(mask))
                for imm in [0x00, 0x01, 0x02, 0x03, 0x04, 0x08, 0x21, 0x4A, 0xF3, 0xFF]:
                    raw = [98,179,253,74,86,209,imm]
                    m = machine(mod, k={2: ALL}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
                    m.step(dec(mod, raw)); self.assertEqual(m.zmm[2], model(SRC, OLD, ALL, 0, imm), hex(imm))
                m = machine(mod, k={7: ALL}, zmm={15: pack_d(OLD), 31: pack_d(SRCB)})
                m.step(dec(mod, [98,19,253,207,86,255,0x21])); self.assertEqual(m.zmm[15], model(SRCB, OLD, ALL, 1, 0x21))
                m = machine(mod, k={1: 0x55}, zmm={0: pack_d(OLD), 16: pack_d(SRC)})
                m.step(dec(mod, [98,179,253,73,86,192,0x02])); self.assertEqual(m.zmm[0], model(SRC, OLD, 0x55, 0, 0x02))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack_d(OLD), 20: pack_d(SRCB)})
                m.step(dec(mod, [98,51,253,75,86,204,0x33])); self.assertEqual(m.zmm[9], model(SRCB, OLD, 0xAA, 0, 0x33))
                m = machine(mod, k={5: ALL}, zmm={8: pack_d(OLD), 29: pack_d(SRC)})
                m.step(dec(mod, [98,19,253,205,86,197,0x01])); self.assertEqual(m.zmm[8], model(SRC, OLD, ALL, 1, 0x01))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
            m.step(dec(mod, [98,179,253,74,86,209,0x10]))
            # M=1 nearest-even: round to multiple of 0.5, remainder
            self.assertEqual(unpack_d(m.zmm[2]), [-0.25, 0.125, 0.0, -0.125, 0.125, 0.125, 0.03125, 0.0])
            m = machine(mod, k={2: ALL}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
            m.step(dec(mod, [98,179,253,74,86,209,0x01]))
            # M=0 floor: round down to integer, remainder in [0,1)
            self.assertEqual(unpack_d(m.zmm[2]), [0.75, 0.625, 0.5, 0.375, 0.125, 0.125, 0.03125, 0.5])
            m = machine(mod, k={2: 0}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
            m.step(dec(mod, [98,179,253,74,86,209,0x10])); self.assertEqual(m.zmm[2], pack_d(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
            m.step(dec(mod, [98,179,253,202,86,209,0x10])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAA}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
            m.step(dec(mod, [98,179,253,74,86,209,0x10]))
            self.assertEqual(unpack_d(m.zmm[2]), [OLD[0], 0.125, OLD[2], -0.125, OLD[4], 0.125, OLD[6], 0.0])
            m = machine(mod, k={2: 1 << 7}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
            m.step(dec(mod, [98,179,253,74,86,209,0x01]))
            self.assertEqual(unpack_d(m.zmm[2]), OLD[:7] + [0.5])
    def test_specials(self):
        src_bits = [0x7FF0000000000000, 0xFFF0000000000000, 0x7FF8000000000001, 0x7FF0000000000001, 0xFFF4000000000000, 0x0000000000000000, 0x8000000000000000, 0x3FF0000000000000]
        # imm 0x01 floor M=0: inf gives +0, NaN quieted payload/sign kept,
        # exact zero difference gives -0 in floor mode
        expected_floor = [0, 0, 0x7FF8000000000001, 0x7FF8000000000001, 0xFFFC000000000000, 0x8000000000000000, 0x8000000000000000, 0x8000000000000000]
        # imm 0x00 nearest: exact zero gives +0
        expected_nearest = [0, 0, 0x7FF8000000000001, 0x7FF8000000000001, 0xFFFC000000000000, 0, 0, 0]
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_d(OLD), 17: pack_bits(src_bits)})
            m.step(dec(mod, [98,179,253,74,86,209,0x01]))
            self.assertEqual(unpack_bits(m.zmm[2]), expected_floor)
            m = machine(mod, k={2: ALL}, zmm={2: pack_d(OLD), 17: pack_bits(src_bits)})
            m.step(dec(mod, [98,179,253,74,86,209,0x00]))
            self.assertEqual(unpack_bits(m.zmm[2]), expected_nearest)
            # masked-off special lanes keep old dest / zero, no quieting
            m = machine(mod, k={2: 0}, zmm={2: pack_d(OLD), 17: pack_bits(src_bits)})
            m.step(dec(mod, [98,179,253,74,86,209,0x01]))
            self.assertEqual(m.zmm[2], pack_d(OLD))
if __name__ == "__main__": unittest.main()
