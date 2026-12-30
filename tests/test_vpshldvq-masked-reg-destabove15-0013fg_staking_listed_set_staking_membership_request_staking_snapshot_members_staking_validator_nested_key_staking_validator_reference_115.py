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

def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

def model(old, fill, counts, mask, z):
    out = []
    for i in range(2):
        if mask >> i & 1:
            c = counts[i] & 63
            out.append(old[i] & 0xFFFFFFFFFFFFFFFF if c == 0 else ((old[i] << c) | (fill[i] >> (64 - c))) & 0xFFFFFFFFFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[i] & 0xFFFFFFFFFFFFFFFF)
    return pack(out)

class MaskedRegDestAbove15Vpshldvq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xDD, 0x0A, 0x71, 0xCD], 17, ("x", 5), 4 | 2 << 5, 6),
                    ([0x62, 0x22, 0xE5, 0x87, 0x71, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6),
                    ([0x62, 0xE2, 0xFD, 0x09, 0x71, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6),
                    ([0x62, 0xE2, 0xDD, 0x8A, 0x71, 0xCD], 17, ("x", 5), 4 | 2 << 5 | 1 << 8, 6),
                    ([0x62, 0x82, 0x9D, 0x02, 0x71, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6),
                    ([0x62, 0xC2, 0xFD, 0x06, 0x71, 0xE0], 20, ("x", 8), 16 | 6 << 5, 6),
                    ([0x62, 0x22, 0xBD, 0x8D, 0x71, 0xC8], 25, ("x", 16), 8 | 5 << 5 | 1 << 8, 6),
                    ([0x62, 0xA2, 0x85, 0x06, 0x71, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpshldvq", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE2, 0xDD, 0x0A, 0x71, 0xCD]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xEA),
                                 (2, 0x5D), (2, 0xDC), (2, 0xDE), (2, 0xDF), (2, 0xD9),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (3, 0x88),
                                 (4, 0x70), (4, 0x72), (4, 0x73), (4, 0xFF),
                                 (5, 0x4D), (5, 0x0D), (5, 0x8D)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                old = [0x123456789ABCDEF0, 0x8000000000000001]
                fill = [0xFEDCBA9876543210, 0x0123456789ABCDEF]
                for mask in range(4):
                    for counts in ([0, 1], [5, 63], [64, 255], [63, 0]):
                        m = machine(mod, k={2: mask}, xmm={17: pack(old), 4: pack(fill), 5: pack(counts)})
                        m.step(dec(mod, [0x62, 0xE2, 0xDD, 0x0A, 0x71, 0xCD]))
                        self.assertEqual(m.xmm[17], model(old, fill, counts, mask, 0), (mask, counts))
                        m = machine(mod, k={2: mask}, xmm={17: pack(old), 4: pack(fill), 5: pack(counts)})
                        m.step(dec(mod, [0x62, 0xE2, 0xDD, 0x8A, 0x71, 0xCD]))
                        self.assertEqual(m.xmm[17], model(old, fill, counts, mask, 1), (mask, counts))
                counts = [5, 63]
                m = machine(mod, k={2: 0x2}, xmm={17: pack(old), 5: pack(counts)})
                m.step(dec(mod, [0x62, 0xE2, 0xF5, 0x02, 0x71, 0xCD]))
                self.assertEqual(m.xmm[17], model(old, old, counts, 0x2, 0))
                m = machine(mod, k={2: 0x1}, xmm={17: pack(counts), 4: pack(fill)})
                m.step(dec(mod, [0x62, 0xA2, 0xDD, 0x0A, 0x71, 0xC9]))
                self.assertEqual(m.xmm[17], model(counts, fill, counts, 0x1, 0))
                m = machine(mod, k={5: 0x1}, xmm={25: pack(old), 8: pack(fill), 16: pack(counts)})
                m.step(dec(mod, [0x62, 0x22, 0xBD, 0x8D, 0x71, 0xC8]))
                self.assertEqual(m.xmm[25], model(old, fill, counts, 0x1, 1))
if __name__ == "__main__": unittest.main()
