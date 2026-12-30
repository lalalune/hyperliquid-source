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

def packd(vals):
    out = 0
    for i, v in enumerate(vals):
        out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

def packq(vals):
    out = 0
    for i, v in enumerate(vals):
        out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

def s32(v):
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v & 0x80000000 else v

def model(a, b, old, mask, z):
    out = []
    for i in range(2):
        if mask >> i & 1:
            out.append((s32(a[2 * i]) * s32(b[2 * i])) & 0xFFFFFFFFFFFFFFFF)
        elif z:
            out.append(0)
        else:
            out.append(old[i] & 0xFFFFFFFFFFFFFFFF)
    return packq(out)

class MaskedRegDestAbove15Vpmuldq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xE5, 0x0A, 0x28, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6),
                    ([0x62, 0x22, 0xFD, 0x0F, 0x28, 0xFB], 31, ("x", 19), 0 | 7 << 5, 6),
                    ([0x62, 0xE2, 0x85, 0x09, 0x28, 0xC0], 16, ("x", 0), 15 | 1 << 5, 6),
                    ([0x62, 0xE2, 0xE5, 0x8A, 0x28, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6),
                    ([0x62, 0x02, 0xF5, 0x03, 0x28, 0xC7], 24, ("x", 31), 17 | 3 << 5, 6),
                    ([0x62, 0x42, 0x85, 0x85, 0x28, 0xC8], 25, ("x", 8), 31 | 5 << 5 | 1 << 8, 6),
                    ([0x62, 0xA2, 0xFD, 0x06, 0x28, 0xE0], 20, ("x", 16), 16 | 6 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpmuldq", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE2, 0xE5, 0x0A, 0x28, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE0), (1, 0xEA),
                                 (2, 0x65), (2, 0xE1), (2, 0xE4), (2, 0xE6), (2, 0xE7),
                                 (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (3, 0x88),
                                 (4, 0xF4), (4, 0x29), (4, 0xFF),
                                 (5, 0x4C), (5, 0x0C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                a = [0xFFFFFFFF, 0x12345678, 0x80000000, 999]
                b = [2, 0xDEADBEEF, 0xFFFFFFFF, 888]
                old = [0x1122334455667788, 0x99AABBCCDDEEFF00]
                for mask in [0, 1, 2, 3, 4, 0xFF]:
                    m = machine(mod, k={2: mask},
                                xmm={17: packq(old), 3: packd(a), 4: packd(b)})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x0A, 0x28, 0xCC]))
                    self.assertEqual(m.xmm[17], model(a, b, old, mask, 0), mask)
                    m = machine(mod, k={2: mask},
                                xmm={17: packq(old), 3: packd(a), 4: packd(b)})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x8A, 0x28, 0xCC]))
                    self.assertEqual(m.xmm[17], model(a, b, old, mask, 1), mask)
                # dest aliases src2 (xmm17) and src1 (xmm17)
                m = machine(mod, k={2: 3}, xmm={17: packd(b), 3: packd(a)})
                m.step(dec(mod, [0x62, 0xA2, 0xE5, 0x0A, 0x28, 0xC9]))
                self.assertEqual(m.xmm[17], model(a, b, [packd(b) & 0xFFFFFFFFFFFFFFFF, packd(b) >> 64], 3, 0))
                m = machine(mod, k={2: 1}, xmm={17: packd(a), 4: packd(b)})
                m.step(dec(mod, [0x62, 0xE2, 0xF5, 0x02, 0x28, 0xCC]))
                self.assertEqual(m.xmm[17], model(a, b, [packd(a) & 0xFFFFFFFFFFFFFFFF, packd(a) >> 64], 1, 0))
                # src1 xmm31 / dest xmm25 zeroing endpoint
                m = machine(mod, k={5: 3}, xmm={25: packq(old), 31: packd(a), 8: packd(b)})
                m.step(dec(mod, [0x62, 0x42, 0x85, 0x85, 0x28, 0xC8]))
                self.assertEqual(m.xmm[25], model(a, b, old, 3, 1))
if __name__ == "__main__":
    unittest.main()
