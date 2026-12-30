import struct, sys, unittest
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

def machine(mod, k=None, xmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (xmm or {}).items(): m.xmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def rnd(bits, imm):
    sign = bits >> 63 & 1; exp = bits >> 52 & 0x7FF; mant = bits & ((1 << 52) - 1)
    if exp == 0x7FF and mant:
        return bits | 1 << 51
    if exp == 0x7FF or not (exp or mant):
        return bits
    frac = imm >> 4; mode = 0 if imm & 4 else imm & 3
    if exp:
        sig = (1 << 52) | mant; shift = exp - 1023 - 52
    else:
        sig = mant; shift = -1074
    if shift + frac >= 0:
        return bits
    drop = -(shift + frac); quot = sig >> drop
    rem = sig & ((1 << drop) - 1); half = 1 << (drop - 1)
    if mode == 0: inc = rem > half or (rem == half and quot & 1)
    elif mode == 1: inc = bool(rem) and sign
    elif mode == 2: inc = bool(rem) and not sign
    else: inc = False
    quot += inc
    if not quot:
        return sign << 63
    blen = quot.bit_length(); e = blen - 1 - frac
    sig53 = quot << (53 - blen)
    return sign << 63 | (e + 1023) << 52 | sig53 & ((1 << 52) - 1)

def pack(vals):
    return vals[0] | vals[1] << 64

SRC = [0x3FF8000000000000, 0x400921FB54442D18]
OLD = [0x4000000000000000, 0xBFF8000000000000]

def model(src, old, mask, z, imm):
    out = []
    for i in range(2):
        if mask >> i & 1: out.append(rnd(src[i], imm))
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)

class MaskedRegDestAbove15Vrndscalepd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0xFD, 0x0A, 0x09, 0xCB, 0x05], 17, ("x", 3), 2 | 0x05 << 8, 7),
                    ([0x62, 0x23, 0xFD, 0x8F, 0x09, 0xFC, 0x0F], 31, ("x", 20), 7 | 8 | 0x0F << 8, 7),
                    ([0x62, 0xE3, 0xFD, 0x09, 0x09, 0xC0, 0x00], 16, ("x", 0), 1, 7),
                    ([0x62, 0xE3, 0xFD, 0x8A, 0x09, 0xCB, 0x21], 17, ("x", 3), 2 | 8 | 0x21 << 8, 7),
                    ([0x62, 0x83, 0xFD, 0x0A, 0x09, 0xCF, 0xA5], 17, ("x", 31), 2 | 0xA5 << 8, 7),
                    ([0x62, 0x23, 0xFD, 0x0B, 0x09, 0xC0, 0x10], 24, ("x", 16), 3 | 0x10 << 8, 7),
                    ([0x62, 0x43, 0xFD, 0x8D, 0x09, 0xC9, 0xFF], 25, ("x", 9), 5 | 8 | 0xFF << 8, 7),
                    ([0x62, 0xA3, 0xFD, 0x0E, 0x09, 0xE1, 0x04], 20, ("x", 17), 6 | 0x04 << 8, 7),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vrndscalepd", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE3, 0xFD, 0x0A, 0x09, 0xCB, 0x05]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xEB),
                                 (2, 0x7D), (2, 0xF5), (2, 0xFC), (2, 0xFE), (2, 0xFF),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x02), (3, 0x08),
                                 (4, 0x08), (4, 0x0A), (4, 0xFF),
                                 (5, 0x4B), (5, 0x0B), (5, 0x8B)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in range(4):
                    m = machine(mod, k={2: mask}, xmm={17: pack(OLD), 3: pack(SRC)})
                    m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x0A, 0x09, 0xCB, 0x05]))
                    self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 0, 0x05), mask)
                    m = machine(mod, k={2: mask}, xmm={17: pack(OLD), 3: pack(SRC)})
                    m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x8A, 0x09, 0xCB, 0x21]))
                    self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 1, 0x21), mask)
                m = machine(mod, k={2: 0xFC}, xmm={17: pack(OLD), 3: pack(SRC)})
                m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x8A, 0x09, 0xCB, 0x00]))
                self.assertEqual(m.xmm[17], model(SRC, OLD, 0, 1, 0))
                vals = [0x3FF8000000000000, 0xBFF8000000000000, 0x3FF4000000000000,
                        0xBFF4000000000000, 0x400921FB54442D18, 0xC00921FB54442D18,
                        0x8000000000000000, 0, 0x7FF0000000000000, 0xFFF0000000000000,
                        0x7FF8000000000001, 0x7FF0000000000001, 0xFFF8123456789ABC,
                        1, 0x000FFFFFFFFFFFFF, 0x800FFFFFFFFFFFFF, 0x0010000000000000,
                        0x3FE0000000000000, 0x3FD5555555555555, 0x43F0000000000000,
                        0x7FEFFFFFFFFFFFFF, 0x3FF0000000000001, 0x3FEFFFFFFFFFFFFF,
                        0x3E70000000000000, 0xBE70000000000000, 0x3FF0000000000000]
                imms = [0x00, 0x01, 0x02, 0x03, 0x10, 0x11, 0x12, 0x13,
                        0x20, 0x21, 0x22, 0x23, 0xF0, 0xF1, 0xF2, 0xF3,
                        0x04, 0x05, 0x06, 0x07, 0x08, 0x0C, 0xA5, 0x5A, 0xFF]
                for j in range(0, len(vals) - 1, 2):
                    pair = vals[j:j + 2]
                    for imm in imms:
                        m = machine(mod, k={2: 3}, xmm={17: pack(OLD), 3: pack(pair)})
                        m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x0A, 0x09, 0xCB, imm]))
                        self.assertEqual(m.xmm[17], model(pair, OLD, 3, 0, imm),
                                         (hex(pair[0]), imm))
                m = machine(mod, k={6: 1}, xmm={20: pack(OLD), 17: pack(SRC)})
                m.step(dec(mod, [0x62, 0xA3, 0xFD, 0x0E, 0x09, 0xE1, 0x04]))
                self.assertEqual(m.xmm[20], model(SRC, OLD, 1, 0, 0x04))
                m = machine(mod, k={2: 2}, xmm={17: pack(SRC)})
                m.step(dec(mod, [0x62, 0xA3, 0xFD, 0x0A, 0x09, 0xC9, 0x00]))
                self.assertEqual(m.xmm[17], model(SRC, SRC, 2, 0, 0))
                m = machine(mod, k={5: 1}, xmm={25: pack(OLD), 9: pack(SRC)})
                m.step(dec(mod, [0x62, 0x43, 0xFD, 0x8D, 0x09, 0xC9, 0xFF]))
                self.assertEqual(m.xmm[25], model(SRC, OLD, 1, 1, 0xFF))
if __name__ == "__main__": unittest.main()
