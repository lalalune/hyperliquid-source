import struct, sys, unittest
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

def getexp(bits):
    exp = bits >> 52 & 0x7FF; mant = bits & ((1 << 52) - 1)
    if exp == 0x7FF and mant: return bits | 1 << 51
    if exp == 0x7FF: return 0x7FF0000000000000
    if not (exp or mant): return 0xFFF0000000000000
    if exp: e = exp - 1023
    else:
        e = -1022; sig = mant
        while not sig >> 52:
            sig <<= 1; e -= 1
    return struct.unpack("<Q", struct.pack("<d", float(e)))[0]

SRC = (0x1122334455667788 << 64) | 0xA5A5A5A5DEADBEEF
OLD = (0x99AABBCCDDEEFF00 << 64) | 0x3FF0000000000000 | (0xFF << 300)
UPPER = SRC & ~((1 << 64) - 1) & ((1 << 128) - 1)

class MaskedMemDestAbove15Vgetexpsd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xD5, 0x0A, 0x43, 0x48, 0x08], "vgetexpsd", 17, ("m", 0, None, 1, 64, False), 8, 2 | 5 << 8, 7),
                    ([0x62, 0x22, 0xAD, 0x83, 0x43, 0x4C, 0x81, 0x10], "vgetexpsd", 25, ("m", 1, 8, 4, 128, False), 8, 3 | 8 | 26 << 8, 8),
                    ([0x62, 0x62, 0x8D, 0x87, 0x43, 0x38], "vgetexpsd", 31, ("m", 0, None, 1, 0, False), 8, 7 | 8 | 30 << 8, 6),
                    ([0x62, 0xE2, 0xD5, 0x0A, 0x43, 0x48, 0x01], "vgetexpsd", 17, ("m", 0, None, 1, 8, False), 8, 2 | 5 << 8, 7),
                    ([0x62, 0x62, 0x8D, 0x07, 0x43, 0x38], "vgetexpsd", 31, ("m", 0, None, 1, 0, False), 8, 7 | 30 << 8, 6),
                    ([0x62, 0xE2, 0xD5, 0x8A, 0x43, 0x48, 0x08], "vgetexpsd", 17, ("m", 0, None, 1, 64, False), 8, 2 | 8 | 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0xD5, 0x0A, 0x43, 0x48, 0x08]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE0), (1, 0xE1), (1, 0xE3), (1, 0xE6),
                                 (2, 0x55), (2, 0xD4), (2, 0xD6), (2, 0xD7), (2, 0xD1),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (3, 0x80),
                                 (4, 0x42), (4, 0x44), (4, 0x27),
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
                                k={7: mask}, mem={0: (8, 0x4000000000000000)})
                    m.step(dec(mod, [0x62, 0x62, 0x8D, p2, 0x43, 0x38]))
                    if mask & 1: low = getexp(0x4000000000000000)
                    elif zero: low = 0
                    else: low = OLD & ((1 << 64) - 1)
                    self.assertEqual(m.zmm[31], low | UPPER)
                    self.assertEqual(m.xmm[31], low | UPPER)
                vals = [0x3FF0000000000000, 0xBFF0000000000000, 0x4000000000000000,
                        0x3FE0000000000000, 0x8000000000000000, 0x0000000000000000,
                        0x7FF0000000000000, 0xFFF0000000000000, 0x7FF8000000000001,
                        0x7FF0000000000001, 0xFFF8123456789ABC, 0x0000000000000001,
                        0x000FFFFFFFFFFFFF, 0x800FFFFFFFFFFFFF, 0x0010000000000000,
                        0x7FEFFFFFFFFFFFFF, 0x4024000000000000, 0xC024000000000000,
                        0x3FF8000000000000, 0x0008000000000000, 0x0000000000000002]
                for mem64 in vals:
                    m = machine(mod, zmm={31: OLD, 30: SRC},
                                k={7: 1}, mem={0: (8, mem64)})
                    m.step(dec(mod, [0x62, 0x62, 0x8D, 0x07, 0x43, 0x38]))
                    self.assertEqual(m.zmm[31], getexp(mem64) | UPPER, hex(mem64))
                m = machine(mod, zmm={17: OLD, 5: SRC},
                            k={2: 1}, mem={64: (8, 0xC024000000000000)})
                m.step(dec(mod, [0x62, 0xE2, 0xD5, 0x0A, 0x43, 0x48, 0x08]))
                self.assertEqual(m.zmm[17], getexp(0xC024000000000000) | UPPER)
if __name__ == "__main__":
    unittest.main()
