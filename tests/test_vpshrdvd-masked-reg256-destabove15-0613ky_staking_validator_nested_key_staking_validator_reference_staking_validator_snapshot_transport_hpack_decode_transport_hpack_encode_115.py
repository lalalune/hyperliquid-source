import sys, unittest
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

def machine(mod, k=None, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

OLD = [0x12345678, 0x80000001, 0xDEADBEEF, 0x00000001, 0xA5A5A5A5, 0xFFFFFFFF, 0x00000000, 0x7FFFFFFF]
SRC1 = [0x9ABCDEF0, 0x13579BDF, 0x2468ACE0, 0xFFFFFFFF, 0x0F0F0F0F, 0x80000000, 0x12345678, 0x00000001]
COUNTS = [0, 1, 31, 32 + 5, 32, 63, 64 + 31, 0xFFFFFFFF]

def model(src1, counts, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1:
            c = counts[i] & 31
            out.append(old[i] & 0xFFFFFFFF if c == 0 else ((old[i] >> c) | (src1[i] << (32 - c))) & 0xFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[i] & 0xFFFFFFFF)
    return pack(out)

class MaskedReg256DestAbove15Vpshrdvd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0x65, 0x2A, 0x73, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x22, 0x65, 0xA7, 0x73, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE2, 0x7D, 0x29, 0x73, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE2, 0x65, 0xAA, 0x73, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x82, 0x1D, 0x22, 0x73, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x22, 0x05, 0x2B, 0x73, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x42, 0x3D, 0xAD, 0x73, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA2, 0x05, 0x26, 0x73, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpshrdvd", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0x65, 0x2A, 0x73, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xEA), (1, 0xE6), (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x70), (4, 0x72), (4, 0x71), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C, 0xC3, 0x96]:
                    m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 3: pack(SRC1), 4: pack(COUNTS)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0x2A, 0x73, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, COUNTS, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC1, COUNTS, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 3: pack(SRC1), 4: pack(COUNTS)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0xAA, 0x73, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, COUNTS, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xFF}, ymm={17: pack(OLD), 3: pack(SRC1), 4: pack(COUNTS)})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0x2A, 0x73, 0xCC]))
                self.assertEqual(m.zmm[17] & 0xFFFFFFFF, OLD[0])
                self.assertEqual((m.zmm[17] >> 32) & 0xFFFFFFFF, ((OLD[1] >> 1) | (SRC1[1] << 31)) & 0xFFFFFFFF)
                self.assertEqual((m.zmm[17] >> 64) & 0xFFFFFFFF, ((OLD[2] >> 31) | (SRC1[2] << 1)) & 0xFFFFFFFF)
                self.assertEqual((m.zmm[17] >> 128) & 0xFFFFFFFF, OLD[4])
                # destination aliasing first source (src1 = ymm17)
                m = machine(mod, k={2: 0xAA}, ymm={17: pack(SRC1), 4: pack(COUNTS)})
                m.step(dec(mod, [0x62, 0xE2, 0x75, 0x22, 0x73, 0xCC]))
                self.assertEqual(m.zmm[17], model(SRC1, COUNTS, SRC1, 0xAA, 0))
                # destination aliasing count source (count = ymm17)
                m = machine(mod, k={2: 0x55}, ymm={17: pack(COUNTS), 3: pack(SRC1)})
                m.step(dec(mod, [0x62, 0xA2, 0x65, 0x2A, 0x73, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC1, COUNTS, COUNTS, 0x55, 0))
                m = machine(mod, k={5: 0x81}, ymm={25: pack(OLD), 8: pack(SRC1), 9: pack(COUNTS)})
                m.step(dec(mod, [0x62, 0x42, 0x3D, 0xAD, 0x73, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC1, COUNTS, OLD, 0x81, 1))
if __name__ == "__main__": unittest.main()
