import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
MODULES = [staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115]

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

def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out

def model(src1, src2, old, mask, z, imm):
    out = []
    for i in range(8):
        if mask >> i & 1: out.append((((src2[i] & 0xFFFF) << 16) | (src1[i] & 0xFFFF)) >> (imm & 15) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[i] & 0xFFFF)
    return pack(out)

class MaskedRegDestAbove15VpshrdwImm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0xDD, 0x0A, 0x72, 0xCD, 0x05], 17, ("x", 5), 4 | 2 << 5 | 5 << 9, 7),
                    ([0x62, 0x23, 0xE5, 0x87, 0x72, 0xFC, 0x3F], 31, ("x", 20), 19 | 7 << 5 | 1 << 8 | 63 << 9, 7),
                    ([0x62, 0xE3, 0xFD, 0x09, 0x72, 0xC1, 0x01], 16, ("x", 1), 0 | 1 << 5 | 1 << 9, 7),
                    ([0x62, 0x03, 0x85, 0x03, 0x72, 0xC7, 0x11], 24, ("x", 31), 31 | 3 << 5 | 17 << 9, 7),
                    ([0x62, 0x43, 0xBD, 0x8D, 0x72, 0xC9, 0x10], 25, ("x", 9), 8 | 5 << 5 | 1 << 8 | 16 << 9, 7),
                    ([0x62, 0xA3, 0xFD, 0x06, 0x72, 0xE1, 0x00], 20, ("x", 17), 16 | 6 << 5, 7),
                    ([0x62, 0xE3, 0xDD, 0x0A, 0x72, 0xCD, 0xFF], 17, ("x", 5), 4 | 2 << 5 | 255 << 9, 7),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpshrdw", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE3, 0xDD, 0x0A, 0x72, 0xCD, 0x05]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE0), (1, 0xE7),
                                 (2, 0x5D), (2, 0xD9), (2, 0xDC), (2, 0xDE), (2, 0xDF),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08),
                                 (4, 0x73), (4, 0x71),
                                 (5, 0x4D), (5, 0x0D), (5, 0x8D)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                src1 = [0x1234, 0x8001, 0xFFFF, 0x0000, 0xABCD, 0x5555, 0xAAAA, 0x0F0F]
                src2 = [0x5678, 0x0002, 0x1234, 0xFFFF, 0x1111, 0x2222, 0x3333, 0xF0F0]
                old = [0xA001, 0xA002, 0xA003, 0xA004, 0xA005, 0xA006, 0xA007, 0xA008]
                for mask in range(256):
                    m = machine(mod, k={2: mask}, xmm={17: pack(old), 4: pack(src1), 5: pack(src2)})
                    m.step(dec(mod, [0x62, 0xE3, 0xDD, 0x0A, 0x72, 0xCD, 0x05]))
                    self.assertEqual(m.xmm[17], model(src1, src2, old, mask, 0, 5), mask)
                    m = machine(mod, k={2: mask}, xmm={17: pack(old), 4: pack(src1), 5: pack(src2)})
                    m.step(dec(mod, [0x62, 0xE3, 0xDD, 0x8A, 0x72, 0xCD, 0x05]))
                    self.assertEqual(m.xmm[17], model(src1, src2, old, mask, 1, 5), mask)
                for imm in (0, 1, 15, 16, 17, 63, 255):
                    m = machine(mod, k={2: 0xFF}, xmm={17: pack(old), 4: pack(src1), 5: pack(src2)})
                    m.step(dec(mod, [0x62, 0xE3, 0xDD, 0x0A, 0x72, 0xCD, imm]))
                    self.assertEqual(m.xmm[17], model(src1, src2, old, 0xFF, 0, imm), imm)
                m = machine(mod, k={2: 0xAA}, xmm={17: pack(src1), 5: pack(src2)})
                m.step(dec(mod, [0x62, 0xE3, 0xF5, 0x02, 0x72, 0xCD, 0x05]))
                self.assertEqual(m.xmm[17], model(src1, src2, src1, 0xAA, 0, 5))
                m = machine(mod, k={5: 0x0F}, xmm={25: pack(old), 8: pack(src1), 9: pack(src2)})
                m.step(dec(mod, [0x62, 0x43, 0xBD, 0x8D, 0x72, 0xC9, 0x10]))
                self.assertEqual(m.xmm[25], model(src1, src2, old, 0x0F, 1, 16))
if __name__ == "__main__": unittest.main()
