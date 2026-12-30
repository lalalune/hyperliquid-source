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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

DATA = [0x12345678, 0x80000001, 0xDEADBEEF, 0x00000001]
COUNT = [4, 1, 31, 32]
OLD = [0xA0000001, 0xA0000002, 0xA0000003, 0xA0000004]

def rol(v, rot):
    rot &= 31
    return ((v << rot) | (v >> (32 - rot))) & 0xFFFFFFFF if rot else v & 0xFFFFFFFF

def model(data, count, old, mask, z):
    out = []
    for i in range(4):
        if mask >> i & 1: out.append(rol(data[i], count[i]))
        elif z: out.append(0)
        else: out.append(old[i] & 0xFFFFFFFF)
    return pack(out)

class MaskedRegDestAbove15Vprolvd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x65, 0x0A, 0x15, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6),
                    ([0x62, 0x22, 0x65, 0x87, 0x15, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6),
                    ([0x62, 0xE2, 0x7D, 0x09, 0x15, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6),
                    ([0x62, 0xE2, 0x65, 0x8A, 0x15, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6),
                    ([0x62, 0x82, 0x1D, 0x02, 0x15, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6),
                    ([0x62, 0x22, 0x05, 0x0B, 0x15, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6),
                    ([0x62, 0x42, 0x3D, 0x8D, 0x15, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6),
                    ([0x62, 0xA2, 0x05, 0x06, 0x15, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vprolvd", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE2, 0x65, 0x0A, 0x15, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xEA),
                                 (2, 0xE5), (2, 0x64), (2, 0x66), (2, 0x67), (2, 0x61),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08),
                                 (4, 0x14), (4, 0x16), (4, 0xFF),
                                 (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in range(16):
                    m = machine(mod, k={2: mask}, xmm={17: pack(OLD), 3: pack(DATA), 4: pack(COUNT)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0x0A, 0x15, 0xCC]))
                    self.assertEqual(m.xmm[17], model(DATA, COUNT, OLD, mask, 0), mask)
                    m = machine(mod, k={2: mask}, xmm={17: pack(OLD), 3: pack(DATA), 4: pack(COUNT)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0x8A, 0x15, 0xCC]))
                    self.assertEqual(m.xmm[17], model(DATA, COUNT, OLD, mask, 1), mask)
                counts = [0, 32, 63, 255]
                m = machine(mod, k={2: 0xF}, xmm={17: pack(OLD), 3: pack(DATA), 4: pack(counts)})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0x0A, 0x15, 0xCC]))
                self.assertEqual(m.xmm[17], model(DATA, counts, OLD, 0xF, 0))
                m = machine(mod, k={2: 0xA}, xmm={17: pack(DATA), 4: pack(COUNT)})
                m.step(dec(mod, [0x62, 0xE2, 0x75, 0x02, 0x15, 0xCC]))
                self.assertEqual(m.xmm[17], model(DATA, COUNT, DATA, 0xA, 0))
                m = machine(mod, k={2: 0x5}, xmm={17: pack(COUNT), 3: pack(DATA)})
                m.step(dec(mod, [0x62, 0xA2, 0x65, 0x0A, 0x15, 0xC9]))
                self.assertEqual(m.xmm[17], model(DATA, COUNT, COUNT, 0x5, 0))
                m = machine(mod, k={5: 0x9}, xmm={25: pack(OLD), 8: pack(DATA), 9: pack(COUNT)})
                m.step(dec(mod, [0x62, 0x42, 0x3D, 0x8D, 0x15, 0xC9]))
                self.assertEqual(m.xmm[25], model(DATA, COUNT, OLD, 0x9, 1))
if __name__ == "__main__": unittest.main()
