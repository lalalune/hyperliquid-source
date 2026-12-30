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

def pack(vals):
    out = 0
    for i, v in enumerate(vals):
        out |= (v & 0xFFFF) << (16 * i)
    return out

def model(a, count, old, mask, z):
    count = count & 0xFFFFFFFFFFFFFFFF
    out = []
    for i in range(8):
        if mask >> i & 1:
            raw = a[i] & 0xFFFF
            signed = raw - 0x10000 if raw & 0x8000 else raw
            if count > 15:
                out.append(0xFFFF if signed < 0 else 0)
            else:
                out.append((signed >> count) & 0xFFFF)
        elif z:
            out.append(0)
        else:
            out.append(old[i] & 0xFFFF)
    return pack(out)

class MaskedRegDestAbove15Vpsraw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x65, 0x0A, 0xE1, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6),
                    ([0x62, 0x21, 0x7D, 0x0F, 0xE1, 0xFB], 31, ("x", 19), 0 | 7 << 5, 6),
                    ([0x62, 0xE1, 0x05, 0x09, 0xE1, 0xC0], 16, ("x", 0), 15 | 1 << 5, 6),
                    ([0x62, 0xE1, 0x65, 0x8A, 0xE1, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6),
                    ([0x62, 0x01, 0x75, 0x03, 0xE1, 0xC7], 24, ("x", 31), 17 | 3 << 5, 6),
                    ([0x62, 0x41, 0x05, 0x85, 0xE1, 0xC8], 25, ("x", 8), 31 | 5 << 5 | 1 << 8, 6),
                    ([0x62, 0xA1, 0x7D, 0x06, 0xE1, 0xE0], 20, ("x", 16), 16 | 6 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpsraw", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE1, 0x65, 0x0A, 0xE1, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE9),
                                 (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67),
                                 (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (3, 0x88),
                                 (4, 0xF7), (4, 0xF4), (4, 0xFF),
                                 (5, 0x4C), (5, 0x0C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                a = [0xFFFF, 0x8000, 0x7FFF, 0x1234, 0xFF00, 0, 0xABCD, 0x0002]
                old = [100, 200, 300, 400, 500, 600, 700, 800]
                for count in [0, 1, 4, 7, 15, 16, 63, 0xFFFFFFFFFFFFFFFF, 0x10000000000000004]:
                    for mask in [0, 1, 0x55, 0xAA, 0x3C, 0xFF]:
                        m = machine(mod, k={2: mask},
                                    xmm={17: pack(old), 3: pack(a), 4: count})
                        m.step(dec(mod, [0x62, 0xE1, 0x65, 0x0A, 0xE1, 0xCC]))
                        self.assertEqual(m.xmm[17], model(a, count, old, mask, 0), (count, mask))
                        m = machine(mod, k={2: mask},
                                    xmm={17: pack(old), 3: pack(a), 4: count})
                        m.step(dec(mod, [0x62, 0xE1, 0x65, 0x8A, 0xE1, 0xCC]))
                        self.assertEqual(m.xmm[17], model(a, count, old, mask, 1), (count, mask))
                # count only from low 64 bits: high bits set, low count 4
                m = machine(mod, k={2: 0xFF}, xmm={17: pack(old), 3: pack(a), 4: (0xFFFF << 64) | 4})
                m.step(dec(mod, [0x62, 0xE1, 0x65, 0x0A, 0xE1, 0xCC]))
                self.assertEqual(m.xmm[17], model(a, 4, old, 0xFF, 0))
                # dest aliases src2 count reg (xmm17 holds count 4) and src1 (xmm17)
                m = machine(mod, k={2: 0xFF}, xmm={17: 4, 3: pack(a)})
                m.step(dec(mod, [0x62, 0xA1, 0x65, 0x0A, 0xE1, 0xC9]))
                self.assertEqual(m.xmm[17], model(a, 4, [4, 0, 0, 0, 0, 0, 0, 0], 0xFF, 0))
                m = machine(mod, k={2: 0x0F}, xmm={17: pack(a), 4: 4})
                m.step(dec(mod, [0x62, 0xE1, 0x75, 0x02, 0xE1, 0xCC]))
                self.assertEqual(m.xmm[17], model(a, 4, a, 0x0F, 0))
                # src1 xmm31 / dest xmm25 zeroing endpoint, count in xmm8
                m = machine(mod, k={5: 0xFF}, xmm={25: pack(old), 31: pack(a), 8: 15})
                m.step(dec(mod, [0x62, 0x41, 0x05, 0x85, 0xE1, 0xC8]))
                self.assertEqual(m.xmm[25], model(a, 15, old, 0xFF, 1))
if __name__ == "__main__":
    unittest.main()
