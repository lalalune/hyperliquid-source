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
def pack_f(vals):
    out = 0
    for i, v in enumerate(vals): out |= struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
    return out
def unpack_f(value):
    return list(struct.unpack("<16f", value.to_bytes(64, "little")))
SRC = [1.5, -2.5, 2.5, 0.4, -0.4, 3.75, -3.75, 100.25, -0.5, 0.5, 7.125, -7.875, 16.0, -16.5, 0.0625, 1234.5]
SRCB = [-0.75, 9.5, -1.25, 0.125, -2.75, 16.5, -0.0, 7.0, 1.0, -0.5, 0.25, 4.5, -1.5, 32.25, -0.0625, 0.5]
OLD = [100.0, -200.0, 300.5, -400.25, 500.0, -600.0, 700.0, -800.0, 900.5, -1000.0, 1100.25, -1200.5, 1300.0, -1400.75, 1500.5, -1600.0]
def rnd(x, imm):
    frac = imm >> 4
    mode = 0 if imm & 4 else imm & 3
    scaled = Fraction(x) * (1 << frac)
    if mode == 0: n = round(scaled)
    elif mode == 1: n = math.floor(scaled)
    elif mode == 2: n = math.ceil(scaled)
    else: n = int(scaled)
    if n == 0: return -0.0 if math.copysign(1.0, x) < 0 else 0.0
    return float(Fraction(n, 1 << frac))
def model(src, old, mask, z, imm):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(rnd(src[lane], imm))
        elif z: out.append(0.0)
        else: out.append(old[lane])
    return pack_f(out)
ALL = (1 << 16) - 1
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,179,125,74,8,209,8], 2, ('x', 17), 130), ([98,179,125,202,8,209,8], 2, ('x', 17), 138), ([98,19,125,207,8,255,255], 15, ('x', 31), 4095), ([98,179,125,73,8,192,0], 0, ('x', 16), 1), ([98,51,125,75,8,204,10], 9, ('x', 20), 163), ([98,19,125,205,8,197,25], 8, ('x', 29), 413), ([98,179,125,78,8,251,40], 7, ('x', 19), 646), ([98,179,125,76,8,221,11], 3, ('x', 21), 180), ([98,51,125,74,8,230,12], 12, ('x', 22), 194), ([98,179,125,73,8,201,0], 1, ('x', 17), 1), ([98,147,125,73,8,232,9], 5, ('x', 24), 145), ([98,51,125,79,8,208,248], 10, ('x', 16), 3975), ([98,179,125,75,8,226,24], 4, ('x', 18), 387)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vrndscaleps", ("x", a), b, 4, cc, 7))
                base = [98,179,125,74,8,209,8]
                bad = []
                for idx, val in [(1,243),(1,163),(1,178),(1,177),(1,187),(1,183),(2,253),(2,117),(2,121),(2,124),(2,126),(2,127),(3,218),(3,10),(3,42),(3,106),(3,66),(3,72),(4,7),(4,9),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x00, 0x18, 0x28, 0x19, 0xF8, 0xFF]:
                    raw = [98,179,125,74,8,209,imm]
                    for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                        m = machine(mod, k={2: mask}, zmm={2: pack_f(OLD), 17: pack_f(SRC)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0, imm), (hex(imm), hex(mask)))
                        self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0, imm) & ((1 << 128) - 1), (hex(imm), hex(mask)))
                    m = machine(mod, k={2: 0xAAAA}, zmm={2: pack_f(OLD), 17: pack_f(SRC)})
                    m.step(dec(mod, [98,179,125,202,8,209,imm]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, 0xAAAA, 1, imm), hex(imm))
                m = machine(mod, k={7: ALL}, zmm={15: pack_f(OLD), 31: pack_f(SRCB)})
                m.step(dec(mod, [98,19,125,207,8,255,255])); self.assertEqual(m.zmm[15], model(SRCB, OLD, ALL, 1, 0xFF))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack_f(OLD), 16: pack_f(SRC)})
                m.step(dec(mod, [98,179,125,73,8,192,0])); self.assertEqual(m.zmm[0], model(SRC, OLD, 0x5555, 0, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack_f(OLD), 20: pack_f(SRCB)})
                m.step(dec(mod, [98,51,125,75,8,204,10])); self.assertEqual(m.zmm[9], model(SRCB, OLD, 0xAAAA, 0, 10))
                m = machine(mod, k={5: ALL}, zmm={8: pack_f(OLD), 29: pack_f(SRC)})
                m.step(dec(mod, [98,19,125,205,8,197,25])); self.assertEqual(m.zmm[8], model(SRC, OLD, ALL, 1, 25))
    def test_anchors(self):
        for mod in MODULES:
            def run(imm, mask=ALL, z=0):
                m = machine(mod, k={2: mask}, zmm={2: pack_f(OLD), 17: pack_f(SRC)})
                m.step(dec(mod, [98,179,125,202 if z else 74,8,209,imm]))
                return m
            m = run(0x08)
            self.assertEqual(unpack_f(m.zmm[2]), [2.0, -2.0, 2.0, 0.0, -0.0, 4.0, -4.0, 100.0, -0.0, 0.0, 7.0, -8.0, 16.0, -16.0, 0.0, 1234.0])
            self.assertEqual((m.zmm[2] >> (32 * 4)) & 0xFFFFFFFF, 0x80000000)
            self.assertEqual((m.zmm[2] >> (32 * 8)) & 0xFFFFFFFF, 0x80000000)
            self.assertEqual(unpack_f(run(0x09).zmm[2]), [1.0, -3.0, 2.0, 0.0, -1.0, 3.0, -4.0, 100.0, -1.0, 0.0, 7.0, -8.0, 16.0, -17.0, 0.0, 1234.0])
            self.assertEqual(unpack_f(run(0x0A).zmm[2]), [2.0, -2.0, 3.0, 1.0, -0.0, 4.0, -3.0, 101.0, -0.0, 1.0, 8.0, -7.0, 16.0, -16.0, 1.0, 1235.0])
            self.assertEqual(unpack_f(run(0x0B).zmm[2]), [1.0, -2.0, 2.0, 0.0, -0.0, 3.0, -3.0, 100.0, -0.0, 0.0, 7.0, -7.0, 16.0, -16.0, 0.0, 1234.0])
            self.assertEqual(unpack_f(run(0x18).zmm[2]), [1.5, -2.5, 2.5, 0.5, -0.5, 4.0, -4.0, 100.0, -0.5, 0.5, 7.0, -8.0, 16.0, -16.5, 0.0, 1234.5])
            self.assertEqual(unpack_f(run(0x28).zmm[2]), [1.5, -2.5, 2.5, 0.5, -0.5, 3.75, -3.75, 100.25, -0.5, 0.5, 7.0, -8.0, 16.0, -16.5, 0.0, 1234.5])
            self.assertEqual(run(0x08, mask=0).zmm[2], pack_f(OLD))
            self.assertEqual(run(0x08, mask=0, z=1).zmm[2], 0)
            got = unpack_f(run(0x08, mask=0xAAAA).zmm[2])
            self.assertEqual(got, [OLD[0], -2.0, OLD[2], 0.0, OLD[4], 4.0, OLD[6], 100.0, OLD[8], 0.0, OLD[10], -8.0, OLD[12], -16.0, OLD[14], 1234.0])
            got = unpack_f(run(0x08, mask=1 << 15).zmm[2])
            self.assertEqual(got, OLD[:15] + [1234.0])
if __name__ == "__main__": unittest.main()
