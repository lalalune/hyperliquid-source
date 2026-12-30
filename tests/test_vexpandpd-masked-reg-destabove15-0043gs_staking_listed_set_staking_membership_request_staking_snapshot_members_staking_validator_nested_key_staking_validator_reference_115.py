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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

def model(src, old, mask, z):
    out = []; idx = 0
    for i in range(2):
        if mask >> i & 1:
            out.append(src[idx] & 0xFFFFFFFFFFFFFFFF); idx += 1
        elif z: out.append(0)
        else: out.append(old[i] & 0xFFFFFFFFFFFFFFFF)
    return pack(out)

class MaskedRegDestAbove15Vexpandpd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xFD, 0x0A, 0x88, 0xCC], 17, ("x", 4), 2 << 5, 6),
                    ([0x62, 0x22, 0xFD, 0x8F, 0x88, 0xFC], 31, ("x", 20), 7 << 5 | 1 << 8, 6),
                    ([0x62, 0xE2, 0xFD, 0x09, 0x88, 0xC0], 16, ("x", 0), 1 << 5, 6),
                    ([0x62, 0xE2, 0xFD, 0x8A, 0x88, 0xCC], 17, ("x", 4), 2 << 5 | 1 << 8, 6),
                    ([0x62, 0x82, 0xFD, 0x0A, 0x88, 0xCF], 17, ("x", 31), 2 << 5, 6),
                    ([0x62, 0x22, 0xFD, 0x0B, 0x88, 0xC0], 24, ("x", 16), 3 << 5, 6),
                    ([0x62, 0x42, 0xFD, 0x8D, 0x88, 0xC9], 25, ("x", 9), 5 << 5 | 1 << 8, 6),
                    ([0x62, 0xA2, 0xFD, 0x0E, 0x88, 0xE1], 20, ("x", 17), 6 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vexpandpd", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE2, 0xFD, 0x0A, 0x88, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xEA),
                                 (2, 0x7D), (2, 0xFC), (2, 0xFE), (2, 0xF5), (2, 0xF9),
                                 (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x02), (3, 0x08),
                                 (4, 0x89), (4, 0x8B), (4, 0xFF),
                                 (5, 0x4C), (5, 0x0C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                src = [0x1111111122222222, 0x80000000FFFFFFFF]
                old = [100, 200]
                for mask in range(4):
                    m = machine(mod, k={2: mask}, xmm={17: pack(old), 4: pack(src)})
                    m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x0A, 0x88, 0xCC]))
                    self.assertEqual(m.xmm[17], model(src, old, mask, 0), mask)
                    m = machine(mod, k={2: mask}, xmm={17: pack(old), 4: pack(src)})
                    m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x8A, 0x88, 0xCC]))
                    self.assertEqual(m.xmm[17], model(src, old, mask, 1), mask)
                m = machine(mod, k={2: 0x2}, xmm={17: pack(src)})
                m.step(dec(mod, [0x62, 0xA2, 0xFD, 0x0A, 0x88, 0xC9]))
                self.assertEqual(m.xmm[17], model(src, src, 0x2, 0))
                m = machine(mod, k={5: 0x1}, xmm={25: pack(old), 9: pack(src)})
                m.step(dec(mod, [0x62, 0x42, 0xFD, 0x8D, 0x88, 0xC9]))
                self.assertEqual(m.xmm[25], model(src, old, 0x1, 1))
if __name__ == "__main__": unittest.main()
