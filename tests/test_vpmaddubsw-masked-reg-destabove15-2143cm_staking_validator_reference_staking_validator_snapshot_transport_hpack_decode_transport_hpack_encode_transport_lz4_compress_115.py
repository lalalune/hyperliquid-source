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

def packb(vals):
    out = 0
    for i, v in enumerate(vals):
        out |= (v & 0xFF) << (8 * i)
    return out

def model(a, b, old, mask, z):
    oldv = old if isinstance(old, int) else pack(old)
    out = []
    for i in range(8):
        if mask >> i & 1:
            total = 0
            for j in (2 * i, 2 * i + 1):
                sb = b[j] - 256 if b[j] >= 128 else b[j]
                total += a[j] * sb
            out.append(max(-32768, min(32767, total)) & 0xFFFF)
        elif z:
            out.append(0)
        else:
            out.append((oldv >> (16 * i)) & 0xFFFF)
    return pack(out)

class MaskedRegDestAbove15Vpmaddubsw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x65, 0x0A, 0x04, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6),
                    ([0x62, 0x22, 0x7D, 0x0F, 0x04, 0xFB], 31, ("x", 19), 0 | 7 << 5, 6),
                    ([0x62, 0xE2, 0x05, 0x09, 0x04, 0xC0], 16, ("x", 0), 15 | 1 << 5, 6),
                    ([0x62, 0xE2, 0x65, 0x8A, 0x04, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6),
                    ([0x62, 0x02, 0x75, 0x03, 0x04, 0xC7], 24, ("x", 31), 17 | 3 << 5, 6),
                    ([0x62, 0x42, 0x05, 0x85, 0x04, 0xC8], 25, ("x", 8), 31 | 5 << 5 | 1 << 8, 6),
                    ([0x62, 0xA2, 0x7D, 0x06, 0x04, 0xE0], 20, ("x", 16), 16 | 6 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpmaddubsw", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE2, 0x65, 0x0A, 0x04, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE0), (1, 0xE3), (1, 0xEA),
                                 (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67),
                                 (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (3, 0x88),
                                 (4, 0xFD), (4, 0x05), (4, 0xFF),
                                 (5, 0x4C), (5, 0x0C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                a = [255, 255, 255, 255, 100, 50, 10, 20, 255, 0, 0, 255, 200, 200, 1, 2]
                b = [127, 127, 128, 128, 254, 3, 255, 127, 127, 128, 127, 255, 100, 156, 255, 128]
                old = [100, 200, 300, 400, 500, 600, 700, 800]
                for mask in [0, 1, 2, 0x55, 0xAA, 0x80, 0x3C, 0xFF]:
                    m = machine(mod, k={2: mask},
                                xmm={17: pack(old), 3: packb(a), 4: packb(b)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0x0A, 0x04, 0xCC]))
                    self.assertEqual(m.xmm[17], model(a, b, old, mask, 0), mask)
                    m = machine(mod, k={2: mask},
                                xmm={17: pack(old), 3: packb(a), 4: packb(b)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0x8A, 0x04, 0xCC]))
                    self.assertEqual(m.xmm[17], model(a, b, old, mask, 1), mask)
                # dest aliases src2 (xmm17) and src1 (xmm17)
                m = machine(mod, k={2: 0xFF}, xmm={17: packb(b), 3: packb(a)})
                m.step(dec(mod, [0x62, 0xA2, 0x65, 0x0A, 0x04, 0xC9]))
                self.assertEqual(m.xmm[17], model(a, b, packb(b), 0xFF, 0))
                m = machine(mod, k={2: 0x0F}, xmm={17: packb(a), 4: packb(b)})
                m.step(dec(mod, [0x62, 0xE2, 0x75, 0x02, 0x04, 0xCC]))
                self.assertEqual(m.xmm[17], model(a, b, packb(a), 0x0F, 0))
                # src1 xmm31 / dest xmm25 zeroing endpoint
                m = machine(mod, k={5: 0xFF}, xmm={25: pack(old), 31: packb(a), 8: packb(b)})
                m.step(dec(mod, [0x62, 0x42, 0x05, 0x85, 0x04, 0xC8]))
                self.assertEqual(m.xmm[25], model(a, b, old, 0xFF, 1))
if __name__ == "__main__":
    unittest.main()
