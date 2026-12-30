import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
MODULES = [staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115]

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

def sra(v, c):
    if c >= 16:
        return 0xFFFF if v & 0x8000 else 0
    return ((v - 0x10000 if v & 0x8000 else v) >> c) & 0xFFFF

def model(a, counts, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1:
            out.append(sra(a[i], counts[i]))
        elif z:
            out.append(0)
        else:
            out.append(old[i] & 0xFFFF)
    return pack(out)

class MaskedRegDestAbove15Vpsravw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xE5, 0x0A, 0x11, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6),
                    ([0x62, 0x22, 0xFD, 0x0F, 0x11, 0xFB], 31, ("x", 19), 0 | 7 << 5, 6),
                    ([0x62, 0xE2, 0x85, 0x09, 0x11, 0xC0], 16, ("x", 0), 15 | 1 << 5, 6),
                    ([0x62, 0xE2, 0xE5, 0x8A, 0x11, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6),
                    ([0x62, 0x02, 0xF5, 0x03, 0x11, 0xC7], 24, ("x", 31), 17 | 3 << 5, 6),
                    ([0x62, 0x42, 0x85, 0x85, 0x11, 0xC8], 25, ("x", 8), 31 | 5 << 5 | 1 << 8, 6),
                    ([0x62, 0xA2, 0xFD, 0x06, 0x11, 0xE0], 20, ("x", 16), 16 | 6 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpsravw", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE2, 0xE5, 0x0A, 0x11, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (1, 0xEA),
                                 (2, 0x65), (2, 0xE1), (2, 0xE4), (2, 0xE6), (2, 0xE7),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08),
                                 (4, 0x12), (4, 0x10), (4, 0xFF),
                                 (5, 0x4C), (5, 0x0C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                a = [0x8001, 0x7FFF, 0x8000, 0x00FF, 0xFFFF, 0x4000, 0xC000, 1]
                counts = [1, 15, 16, 0xFFFF, 17, 2, 16, 0]
                old = [100 + i for i in range(8)]
                for mask in (0x00, 0xA5, 0x5A, 0xFF, 0x81):
                    m = machine(mod, k={2: mask},
                                xmm={17: pack(old), 3: pack(a), 4: pack(counts)})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x0A, 0x11, 0xCC]))
                    self.assertEqual(m.xmm[17], model(a, counts, old, mask, 0), mask)
                    m = machine(mod, k={2: mask},
                                xmm={17: pack(old), 3: pack(a), 4: pack(counts)})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x8A, 0x11, 0xCC]))
                    self.assertEqual(m.xmm[17], model(a, counts, old, mask, 1), mask)
                # dest aliases src2 counts (xmm17) and src1 (xmm17)
                m = machine(mod, k={2: 0xFF}, xmm={17: pack(counts), 3: pack(a)})
                m.step(dec(mod, [0x62, 0xA2, 0xE5, 0x0A, 0x11, 0xC9]))
                self.assertEqual(m.xmm[17], model(a, counts, counts, 0xFF, 0))
                m = machine(mod, k={2: 0xA5}, xmm={17: pack(a), 4: pack(counts)})
                m.step(dec(mod, [0x62, 0xE2, 0xF5, 0x02, 0x11, 0xCC]))
                self.assertEqual(m.xmm[17], model(a, counts, a, 0xA5, 0))
                # src1 xmm31 / dest xmm25 zeroing endpoint
                m = machine(mod, k={5: 0x3C}, xmm={25: pack(old), 31: pack(a), 8: pack(counts)})
                m.step(dec(mod, [0x62, 0x42, 0x85, 0x85, 0x11, 0xC8]))
                self.assertEqual(m.xmm[25], model(a, counts, old, 0x3C, 1))
if __name__ == "__main__":
    unittest.main()
