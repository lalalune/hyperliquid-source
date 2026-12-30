import sys, unittest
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

def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

OLD = [0x123456789ABCDEF0, 0x8000000000000001, 0xDEADBEEFCAFEBABE, 0x0000000000000001]
SRC1 = [0x9ABCDEF012345678, 0x13579BDF2468ACE0, 0xFFFFFFFFFFFFFFFF, 0xA5A5A5A5A5A5A5A5]
COUNTS = [0, 1, 63, 64 + 5]
COUNTS2 = [0xFFFFFFFFFFFFFFFF, 32, 64, 255]

def model(src1, counts, old, mask, z):
    out = []
    for i in range(4):
        if mask >> i & 1:
            c = counts[i] & 63
            out.append(old[i] & 0xFFFFFFFFFFFFFFFF if c == 0 else (((old[i] << c) & 0xFFFFFFFFFFFFFFFF) | (src1[i] >> (64 - c))) & 0xFFFFFFFFFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[i] & 0xFFFFFFFFFFFFFFFF)
    return pack(out)

class MaskedReg256DestAbove15Vpshldvq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0xE5, 0x2A, 0x71, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x22, 0xE5, 0xA7, 0x71, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE2, 0xFD, 0x29, 0x71, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE2, 0xE5, 0xAA, 0x71, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x82, 0x9D, 0x22, 0x71, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x22, 0x85, 0x2B, 0x71, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x42, 0xBD, 0xAD, 0x71, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA2, 0x85, 0x26, 0x71, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpshldvq", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0xE5, 0x2A, 0x71, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0x65), (2, 0xE1), (2, 0xE4), (2, 0xE6), (2, 0xE7), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x70), (4, 0x72), (4, 0x73), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in range(16):
                    m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 3: pack(SRC1), 4: pack(COUNTS)})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x71, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, COUNTS, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC1, COUNTS, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 3: pack(SRC1), 4: pack(COUNTS)})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0xAA, 0x71, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, COUNTS, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xF}, ymm={17: pack(OLD), 3: pack(SRC1), 4: pack(COUNTS2)})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x71, 0xCC]))
                self.assertEqual(m.zmm[17], model(SRC1, COUNTS2, OLD, 0xF, 0))
                m = machine(mod, k={2: 0xF}, ymm={17: pack(OLD), 3: pack(SRC1), 4: pack(COUNTS)})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x71, 0xCC]))
                self.assertEqual(m.zmm[17] & 0xFFFFFFFFFFFFFFFF, OLD[0])
                self.assertEqual((m.zmm[17] >> 64) & 0xFFFFFFFFFFFFFFFF, (((OLD[1] << 1) & 0xFFFFFFFFFFFFFFFF) | (SRC1[1] >> 63)) & 0xFFFFFFFFFFFFFFFF)
                self.assertEqual((m.zmm[17] >> 128) & 0xFFFFFFFFFFFFFFFF, (((OLD[2] << 63) & 0xFFFFFFFFFFFFFFFF) | (SRC1[2] >> 1)) & 0xFFFFFFFFFFFFFFFF)
                # destination aliasing first source (src1 = ymm17)
                m = machine(mod, k={2: 0xA}, ymm={17: pack(SRC1), 4: pack(COUNTS)})
                m.step(dec(mod, [0x62, 0xE2, 0xF5, 0x22, 0x71, 0xCC]))
                self.assertEqual(m.zmm[17], model(SRC1, COUNTS, SRC1, 0xA, 0))
                # destination aliasing count source (count = ymm17)
                m = machine(mod, k={2: 0x5}, ymm={17: pack(COUNTS), 3: pack(SRC1)})
                m.step(dec(mod, [0x62, 0xA2, 0xE5, 0x2A, 0x71, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC1, COUNTS, COUNTS, 0x5, 0))
                m = machine(mod, k={5: 0x9}, ymm={25: pack(OLD), 8: pack(SRC1), 9: pack(COUNTS2)})
                m.step(dec(mod, [0x62, 0x42, 0xBD, 0xAD, 0x71, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC1, COUNTS2, OLD, 0x9, 1))
if __name__ == "__main__": unittest.main()
