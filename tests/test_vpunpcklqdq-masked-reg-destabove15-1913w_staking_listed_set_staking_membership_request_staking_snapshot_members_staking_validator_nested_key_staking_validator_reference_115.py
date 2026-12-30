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

def machine(mod, k=None, mem=None, regs=None, xmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (xmm or {}).items(): m.xmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def model(src1, src2, old, mask, z):
    lanes = [src1 & 0xFFFFFFFFFFFFFFFF, src2 & 0xFFFFFFFFFFFFFFFF]
    out = 0
    for i in range(2):
        if mask >> i & 1:
            lane = lanes[i]
        elif z:
            lane = 0
        else:
            lane = (old >> (64 * i)) & 0xFFFFFFFFFFFFFFFF
        out |= lane << (64 * i)
    return out

class MaskedRegDestAbove15Vpunpcklqdq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0xE5, 0x0A, 0x6C, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6),
                    ([0x62, 0x21, 0xFD, 0x0F, 0x6C, 0xFB], 31, ("x", 19), 0 | 7 << 5, 6),
                    ([0x62, 0xE1, 0x85, 0x09, 0x6C, 0xC0], 16, ("x", 0), 15 | 1 << 5, 6),
                    ([0x62, 0xE1, 0xE5, 0x8A, 0x6C, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6),
                    ([0x62, 0x01, 0xF5, 0x03, 0x6C, 0xC7], 24, ("x", 31), 17 | 3 << 5, 6),
                    ([0x62, 0x41, 0x85, 0x85, 0x6C, 0xC8], 25, ("x", 8), 31 | 5 << 5 | 1 << 8, 6),
                    ([0x62, 0xA1, 0xFD, 0x06, 0x6C, 0xE0], 20, ("x", 16), 16 | 6 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpunpcklqdq", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE1, 0xE5, 0x0A, 0x6C, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE9), (1, 0xE2), (1, 0xE0), (1, 0xE5), (1, 0xEA),
                                 (2, 0x65), (2, 0xE1), (2, 0xE4), (2, 0xE6), (2, 0xE7),
                                 (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08),
                                 (4, 0x6B), (4, 0x6D), (4, 0x26),
                                 (5, 0x4C), (5, 0x0C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                src1 = 0xBBBBBBBBBBBBBBBB1111111111111111
                src2 = 0xDDDDDDDDDDDDDDDD2222222222222222
                old = 0x99999999999999998888888888888888
                for mask in [0, 1, 2, 3, 0xFF, 0xAA]:
                    m = machine(mod, k={2: mask}, xmm={17: old, 3: src1, 4: src2})
                    m.step(dec(mod, [0x62, 0xE1, 0xE5, 0x0A, 0x6C, 0xCC]))
                    self.assertEqual(m.xmm[17], model(src1, src2, old, mask, 0), mask)
                    m = machine(mod, k={2: mask}, xmm={17: old, 3: src1, 4: src2})
                    m.step(dec(mod, [0x62, 0xE1, 0xE5, 0x8A, 0x6C, 0xCC]))
                    self.assertEqual(m.xmm[17], model(src1, src2, old, mask, 1), mask)
                # dest aliases src2 (xmm17) and src1 (xmm17)
                m = machine(mod, k={2: 3}, xmm={17: src2, 3: src1})
                m.step(dec(mod, [0x62, 0xA1, 0xE5, 0x0A, 0x6C, 0xC9]))
                self.assertEqual(m.xmm[17], model(src1, src2, src2, 3, 0))
                m = machine(mod, k={2: 2}, xmm={17: src1, 4: src2})
                m.step(dec(mod, [0x62, 0xE1, 0xF5, 0x02, 0x6C, 0xCC]))
                self.assertEqual(m.xmm[17], model(src1, src2, src1, 2, 0))
                # src1 xmm31 / dest xmm25 zeroing endpoint
                m = machine(mod, k={5: 3}, xmm={25: old, 31: src1, 8: src2})
                m.step(dec(mod, [0x62, 0x41, 0x85, 0x85, 0x6C, 0xC8]))
                self.assertEqual(m.xmm[25], model(src1, src2, old, 3, 1))
if __name__ == "__main__":
    unittest.main()
