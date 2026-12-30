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

def machine(mod, zmm=None, k=None, mem=None, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def getmant(bits, imm):
    sign = bits >> 63 & 1; exp = bits >> 52 & 0x7FF; mant = bits & 0xFFFFFFFFFFFFF
    interval = imm & 3; mode = imm >> 2 & 3
    if exp == 0x7FF and mant:
        return bits | 0x8000000000000
    if exp == 0x7FF or not (exp or mant):
        if mode >= 2 and sign and exp == 0x7FF:
            return 0xFFF8000000000000
        if mode == 0 or (mode == 2 and not exp):
            return sign << 63 | 0x3FF0000000000000
        return 0x3FF0000000000000
    if sign and mode >= 2:
        return 0xFFF8000000000000
    if exp:
        e = exp - 1023; sig = 0x10000000000000 | mant
    else:
        sig = mant; e = -1022
        while not sig & 0x10000000000000:
            sig <<= 1; e -= 1
    if interval == 0: rf = 1023
    elif interval == 1: rf = 1022 if e & 1 else 1023
    elif interval == 2: rf = 1022
    else: rf = 1022 if sig >= 0x18000000000000 else 1023
    return (sign if mode == 0 else 0) << 63 | rf << 52 | sig & 0xFFFFFFFFFFFFF

SRC = (0x1122334455667788 << 64) | 0xA5A5A5A5DEADBEEF
OLD = (0x99AABBCCDDEEFF00 << 64) | 0x3F80000040000000 | (0xFF << 300)
UPPER = SRC & ~0xFFFFFFFFFFFFFFFF & ((1 << 128) - 1)

class MaskedMemDestAbove15Vgetmantsd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0xD5, 0x0A, 0x27, 0x48, 0x04, 0x00], "vgetmantsd", 17, ("m", 0, None, 1, 32, False), 8, 2 | 5 << 8, 8),
                    ([0x62, 0x23, 0xAD, 0x83, 0x27, 0x4C, 0x81, 0x08, 0x05], "vgetmantsd", 25, ("m", 1, 8, 4, 64, False), 8, 3 | 8 | 26 << 8 | 5 << 16, 9),
                    ([0x62, 0x63, 0x8D, 0x87, 0x27, 0x38, 0x0F], "vgetmantsd", 31, ("m", 0, None, 1, 0, False), 8, 7 | 8 | 30 << 8 | 15 << 16, 7),
                    ([0x62, 0xE3, 0xD5, 0x0A, 0x27, 0x48, 0x01, 0xA5], "vgetmantsd", 17, ("m", 0, None, 1, 8, False), 8, 2 | 5 << 8 | 0xA5 << 16, 8),
                    ([0x62, 0x63, 0x8D, 0x07, 0x27, 0x38, 0x0A], "vgetmantsd", 31, ("m", 0, None, 1, 0, False), 8, 7 | 30 << 8 | 10 << 16, 7),
                    ([0x62, 0xE3, 0xD5, 0x8A, 0x27, 0x48, 0x04, 0x00], "vgetmantsd", 17, ("m", 0, None, 1, 32, False), 8, 2 | 8 | 5 << 8, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE3, 0xD5, 0x0A, 0x27, 0x48, 0x04, 0x00]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE0), (1, 0xE1), (1, 0xE7),
                                 (2, 0x55), (2, 0xD4), (2, 0xD6), (2, 0xD7), (2, 0xD1),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (3, 0x80),
                                 (4, 0x26), (4, 0x28), (4, 0x5A),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask, zero in [(1, False), (0, False), (0, True), (0xFE, True), (0xFF, True), (0xFE, False), (2, True)]:
                    p2 = 0x87 if zero else 0x07
                    m = machine(mod, zmm={31: OLD, 30: SRC},
                                k={7: mask}, mem={0: (8, 0x3FF8000000000000)})
                    m.step(dec(mod, [0x62, 0x63, 0x8D, p2, 0x27, 0x38, 0x00]))
                    if mask & 1: low = getmant(0x3FF8000000000000, 0)
                    elif zero: low = 0
                    else: low = OLD & 0xFFFFFFFFFFFFFFFF
                    self.assertEqual(m.zmm[31], low | UPPER)
                    self.assertEqual(m.xmm[31], low | UPPER)
                vals = [0x3ff8000000000000, 0xbff8000000000000, 0x4008000000000000, 0x4018000000000000, 0x8000000000000000, 0x0, 0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000000001, 0x7ff0000000000001, 0xfff8123456789abc, 0x1, 0xfffffffffffff, 0x800fffffffffffff, 0x4002000000000000, 0xc002000000000000, 0x3ff0000000000000, 0xbff0000000000000, 0x3fffffffffffffff, 0x10000000000000]
                for mem64 in vals:
                    for imm in list(range(16)) + [0xF0, 0xA5, 0x5A, 0xFF]:
                        m = machine(mod, zmm={31: OLD, 30: SRC},
                                    k={7: 1}, mem={0: (8, mem64)})
                        m.step(dec(mod, [0x62, 0x63, 0x8D, 0x07, 0x27, 0x38, imm]))
                        self.assertEqual(m.zmm[31], getmant(mem64, imm) | UPPER,
                                         (hex(mem64), imm))
                m = machine(mod, zmm={17: OLD, 5: SRC},
                            k={2: 1}, mem={32: (8, 0xC002000000000000)})
                m.step(dec(mod, [0x62, 0xE3, 0xD5, 0x0A, 0x27, 0x48, 0x04, 0x0B]))
                self.assertEqual(m.zmm[17], getmant(0xC002000000000000, 0x0B) | UPPER)
if __name__ == "__main__":
    unittest.main()
