import math, struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
MODULES = [staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, k=None, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out

def dbits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
def dval(b): return struct.unpack("<d", struct.pack("<Q", b))[0]

def range_lane(a, b, imm8):
    sign_bit = 1 << 63; mag_mask = sign_bit - 1
    inf_mag = 0x7FF << 52; quiet_bit = 1 << 51
    cmp_op = imm8 & 3
    a_nan = a & mag_mask > inf_mag; b_nan = b & mag_mask > inf_mag
    if a_nan and not a & quiet_bit: return a | quiet_bit
    if b_nan and not b & quiet_bit: return b | quiet_bit
    if b_nan: tmp = a
    elif a_nan: tmp = b
    elif not a & mag_mask and not b & mag_mask and (a ^ b) & sign_bit:
        tmp = sign_bit if not cmp_op & 1 else 0
    elif cmp_op >= 2 and a & mag_mask == b & mag_mask and (a ^ b) & sign_bit:
        tmp = a
    else:
        fa, fb = dval(a), dval(b)
        if cmp_op >= 2: fa, fb = abs(fa), abs(fb)
        tmp = (b if fa <= fb else a) if cmp_op & 1 else (a if fa <= fb else b)
    sign_ctl = imm8 >> 2 & 3
    if sign_ctl == 0: return (a & sign_bit) | (tmp & mag_mask)
    if sign_ctl == 1: return tmp
    if sign_ctl == 2: return tmp & mag_mask
    return sign_bit | (tmp & mag_mask)

SRC1 = [dbits(2.0), dbits(-3.0), dbits(1.5), dbits(-0.5)]
SRC2 = [dbits(1.0), dbits(-4.0), dbits(-2.5), dbits(0.25)]
OLD = [0xA0A0A0A0A0A0A0A0, 0xB1B1B1B1B1B1B1B1, 0xC2C2C2C2C2C2C2C2, 0xD3D3D3D3D3D3D3D3]
def model(s1, s2, old, mask, z, imm8):
    out = []
    for i in range(4):
        if mask >> i & 1: out.append(range_lane(s1[i], s2[i], imm8))
        elif z: out.append(0)
        else: out.append(old[i])
    return packq(out)

class MaskedReg256DestAbove15Vrangepd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE3, 0xE5, 0x2A, 0x50, 0xCC, 0x05], 17, ("x", 4), 3 | 2 << 5 | 5 << 9, 7), ([0x62, 0x23, 0xE5, 0xA7, 0x50, 0xFC, 0x0A], 31, ("x", 20), 19 | 7 << 5 | 1 << 8 | 10 << 9, 7), ([0x62, 0xE3, 0xFD, 0x29, 0x50, 0xC0, 0x00], 16, ("x", 0), 0 | 1 << 5, 7), ([0x62, 0xE3, 0xE5, 0xAA, 0x50, 0xCC, 0x0F], 17, ("x", 4), 3 | 2 << 5 | 1 << 8 | 15 << 9, 7), ([0x62, 0x83, 0x9D, 0x22, 0x50, 0xCF, 0x06], 17, ("x", 31), 28 | 2 << 5 | 6 << 9, 7), ([0x62, 0x23, 0x85, 0x2B, 0x50, 0xC0, 0x09], 24, ("x", 16), 15 | 3 << 5 | 9 << 9, 7), ([0x62, 0x43, 0xBD, 0xAD, 0x50, 0xC9, 0x0C], 25, ("x", 9), 8 | 5 << 5 | 1 << 8 | 12 << 9, 7), ([0x62, 0xA3, 0x85, 0x26, 0x50, 0xE1, 0x03], 20, ("x", 17), 31 | 6 << 5 | 3 << 9, 7), ([0x62, 0xA3, 0xFD, 0x22, 0x50, 0xCA, 0x01], 17, ("x", 18), 16 | 2 << 5 | 1 << 9, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vrangepd", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE3, 0xE5, 0x2A, 0x50, 0xCC, 0x05]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0), (1, 0xE7), (2, 0x65), (2, 0xE1), (2, 0xE4), (2, 0xE6), (2, 0xE7), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x4F), (4, 0x51), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C), (6, 0x10), (6, 0xF5), (6, 0x80)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm8 in range(16):
                    raw = [0x62, 0xE3, 0xE5, 0x2A, 0x50, 0xCC, imm8]
                    rawz = [0x62, 0xE3, 0xE5, 0xAA, 0x50, 0xCC, imm8]
                    for mask in [0, 0xF, 0xA, 0x5, 0xFF]:
                        m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 3: packq(SRC1), 4: packq(SRC2)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 0, imm8), (imm8, hex(mask)))
                        self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0, imm8) & ((1 << 128) - 1), (imm8, hex(mask)))
                        m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 3: packq(SRC1), 4: packq(SRC2)})
                        m.step(dec(mod, rawz))
                        self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 1, imm8), (imm8, hex(mask)))
                for imm8, expect in [(0x00, [1.0, -4.0, 2.5, -0.5]), (0x05, [2.0, -3.0, 1.5, 0.25]), (0x0A, [1.0, 3.0, 1.5, 0.25]), (0x0F, [-2.0, -4.0, -2.5, -0.5])]:
                    m = machine(mod, k={2: 0xF}, ymm={17: packq(OLD), 3: packq(SRC1), 4: packq(SRC2)})
                    m.step(dec(mod, [0x62, 0xE3, 0xE5, 0x2A, 0x50, 0xCC, imm8]))
                    self.assertEqual([dval((m.zmm[17] >> (64*i)) & ((1<<64)-1)) for i in range(4)], expect, hex(imm8))
                s1 = [0x7FF4000000000001, dbits(1.0), 0x7FFC000000000002, dbits(-2.0)]
                s2 = [dbits(1.0), 0xFFF4000000000003, dbits(3.0), 0x7FFC000000000004]
                m = machine(mod, k={2: 0xF}, ymm={17: packq(OLD), 3: packq(s1), 4: packq(s2)})
                m.step(dec(mod, [0x62, 0xE3, 0xE5, 0x2A, 0x50, 0xCC, 0x05]))
                self.assertEqual(m.zmm[17], packq([0x7FFC000000000001, 0xFFFC000000000003, dbits(3.0), dbits(-2.0)]))
                s1 = [dbits(0.0), dbits(-0.0), dbits(-2.0), dbits(float("inf"))]
                s2 = [dbits(-0.0), dbits(0.0), dbits(2.0), dbits(-1.0)]
                for imm8, expect in [(0x04, [dbits(-0.0), dbits(-0.0), dbits(-2.0), dbits(-1.0)]), (0x05, [dbits(0.0), dbits(0.0), dbits(2.0), dbits(float("inf"))]), (0x06, [dbits(-0.0), dbits(-0.0), dbits(-2.0), dbits(-1.0)]), (0x07, [dbits(0.0), dbits(0.0), dbits(-2.0), dbits(float("inf"))])]:
                    m = machine(mod, k={2: 0xF}, ymm={17: packq(OLD), 3: packq(s1), 4: packq(s2)})
                    m.step(dec(mod, [0x62, 0xE3, 0xE5, 0x2A, 0x50, 0xCC, imm8]))
                    self.assertEqual(m.zmm[17], packq(expect), hex(imm8))
                m = machine(mod, k={2: 0xA}, ymm={17: packq(SRC1), 4: packq(SRC2)})
                m.step(dec(mod, [0x62, 0xE3, 0xF5, 0x22, 0x50, 0xCC, 0x05]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, 0xA, 0, 5))
                m = machine(mod, k={2: 0x5}, ymm={17: packq(SRC2), 3: packq(SRC1)})
                m.step(dec(mod, [0x62, 0xA3, 0xE5, 0x2A, 0x50, 0xC9, 0x05]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC2, 0x5, 0, 5))
                m = machine(mod, k={5: 0x9}, ymm={25: packq(OLD), 8: packq(SRC1), 9: packq(SRC2)})
                m.step(dec(mod, [0x62, 0x43, 0xBD, 0xAD, 0x50, 0xC9, 0x0C]))
                self.assertEqual(m.zmm[25], model(SRC1, SRC2, OLD, 0x9, 1, 12))
if __name__ == "__main__": unittest.main()
