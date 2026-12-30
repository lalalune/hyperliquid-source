import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
MODULES = [staking_listed_set115, staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115]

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

def pack(vals, bits):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << bits) - 1)) << (bits * i)
    return out

BITS = 32
DEST = [0x01234567, 0x89ABCDEF, 0xFEDCBA98, 0x76543210, 0x0F0F0F0F, 0xF0F0F0F0, 0xAAAAAAAA, 0x55555555]
SRC1 = [0x11111111, 0x22222222, 0x33333333, 0x44444444, 0x12345678, 0x9ABCDEF0, 0x13579BDF, 0x2468ACE0]
SRC2 = [0xFF00FF00, 0x00FF00FF, 0xF0F0F0F0, 0x0F0F0F0F, 0x87654321, 0x0FEDCBA9, 0xFDB97531, 0x0ECA8642]

def model(s1, s2, d, imm, mask, z):
    out = []
    for i in range(len(d)):
        if mask >> i & 1:
            lane = 0
            for bit in range(32):
                idx = ((d[i] >> bit & 1) << 2) | ((s1[i] >> bit & 1) << 1) | (s2[i] >> bit & 1)
                lane |= (imm >> idx & 1) << bit
            out.append(lane)
        elif z: out.append(0)
        else: out.append(d[i])
    return pack(out, BITS)

class MaskedRegDestAbove15Vpternlogd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE3, 0x65, 0x2A, 0x25, 0xCC, 0x96], 17, ("x", 4), 3 | 2 << 5 | 0x96 << 9, 7), ([0x62, 0x23, 0x65, 0xA7, 0x25, 0xFC, 0xE8], 31, ("x", 20), 19 | 7 << 5 | 1 << 8 | 0xE8 << 9, 7), ([0x62, 0xE3, 0x7D, 0x29, 0x25, 0xC0, 0x00], 16, ("x", 0), 0 | 1 << 5 | 0x00 << 9, 7), ([0x62, 0xE3, 0x65, 0xAA, 0x25, 0xCC, 0xFF], 17, ("x", 4), 3 | 2 << 5 | 1 << 8 | 0xFF << 9, 7), ([0x62, 0x83, 0x1D, 0x22, 0x25, 0xCF, 0x5A], 17, ("x", 31), 28 | 2 << 5 | 0x5A << 9, 7), ([0x62, 0x23, 0x05, 0x2B, 0x25, 0xC0, 0xCA], 24, ("x", 16), 15 | 3 << 5 | 0xCA << 9, 7), ([0x62, 0x43, 0x3D, 0xAD, 0x25, 0xC9, 0x3C], 25, ("x", 9), 8 | 5 << 5 | 1 << 8 | 0x3C << 9, 7), ([0x62, 0xA3, 0x05, 0x26, 0x25, 0xE1, 0xA5], 20, ("x", 17), 31 | 6 << 5 | 0xA5 << 9, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpternlogd", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE3, 0x65, 0x2A, 0x25, 0xCC, 0x96]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xEB), (1, 0xE7), (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x24), (4, 0x26), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0x00, 0xFF, 0x96, 0xE8, 0x5A, 0xCA, 0x3C, 0xA5, 0x0F, 0xF0, 0x69]:
                    for mask in [0, 0xFF, 0xAA, 0x55, 0x99, 0x66]:
                        m = machine(mod, k={2: mask}, xmm={17: pack(DEST, BITS), 3: pack(SRC1, BITS), 4: pack(SRC2, BITS)})
                        m.step(dec(mod, [0x62, 0xE3, 0x65, 0x2A, 0x25, 0xCC, imm]))
                        self.assertEqual(m.xmm[17], model(SRC1, SRC2, DEST, imm, mask, 0), (imm, mask))
                        m = machine(mod, k={2: mask}, xmm={17: pack(DEST, BITS), 3: pack(SRC1, BITS), 4: pack(SRC2, BITS)})
                        m.step(dec(mod, [0x62, 0xE3, 0x65, 0xAA, 0x25, 0xCC, imm]))
                        self.assertEqual(m.xmm[17], model(SRC1, SRC2, DEST, imm, mask, 1), (imm, mask))
                m = machine(mod, k={2: 0xAA}, xmm={17: pack(DEST, BITS), 4: pack(SRC2, BITS)})
                m.step(dec(mod, [0x62, 0xE3, 0x75, 0x22, 0x25, 0xCC, 0x96]))
                self.assertEqual(m.xmm[17], model(DEST, SRC2, DEST, 0x96, 0xAA, 0))
                m = machine(mod, k={2: 0x55}, xmm={17: pack(DEST, BITS), 3: pack(SRC1, BITS)})
                m.step(dec(mod, [0x62, 0xA3, 0x65, 0x2A, 0x25, 0xC9, 0xE8]))
                self.assertEqual(m.xmm[17], model(SRC1, DEST, DEST, 0xE8, 0x55, 0))
                m = machine(mod, k={2: 0xFF}, xmm={17: pack(DEST, BITS)})
                m.step(dec(mod, [0x62, 0xA3, 0x75, 0x22, 0x25, 0xC9, 0xCA]))
                self.assertEqual(m.xmm[17], model(DEST, DEST, DEST, 0xCA, 0xFF, 0))
                m = machine(mod, k={5: 0x99}, xmm={25: pack(DEST, BITS), 8: pack(SRC1, BITS), 9: pack(SRC2, BITS)})
                m.step(dec(mod, [0x62, 0x43, 0x3D, 0xAD, 0x25, 0xC9, 0x3C]))
                self.assertEqual(m.xmm[25], model(SRC1, SRC2, DEST, 0x3C, 0x99, 1))
if __name__ == "__main__": unittest.main()
