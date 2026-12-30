import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
MODULES = [staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115]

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
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out

DATA = [0x10 + i for i in range(16)]
INDEX = [15, 0, 0x80, 0x8F, 3, 0xFF, 7, 1, 14, 2, 0x70, 5, 9, 0x81, 12, 4]
OLD = [0xA0 + i for i in range(16)]

def model(data, index, old, mask, z):
    out = []
    for i in range(16):
        if mask >> i & 1:
            idx = index[i] & 0xFF
            out.append(0 if idx & 0x80 else data[idx & 15] & 0xFF)
        elif z: out.append(0)
        else: out.append(old[i] & 0xFF)
    return pack(out)

class MaskedRegDestAbove15Vpshufb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x65, 0x0A, 0x00, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6),
                    ([0x62, 0x22, 0x65, 0x87, 0x00, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6),
                    ([0x62, 0xE2, 0x7D, 0x09, 0x00, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6),
                    ([0x62, 0xE2, 0x65, 0x8A, 0x00, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6),
                    ([0x62, 0x82, 0x1D, 0x02, 0x00, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6),
                    ([0x62, 0x22, 0x05, 0x0B, 0x00, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6),
                    ([0x62, 0x42, 0x3D, 0x8D, 0x00, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6),
                    ([0x62, 0xA2, 0x05, 0x06, 0x00, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpshufb", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE2, 0x65, 0x0A, 0x00, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xEA),
                                 (2, 0xE5), (2, 0x64), (2, 0x66), (2, 0x67), (2, 0x61),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08),
                                 (4, 0x01), (4, 0x15), (4, 0xFF),
                                 (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x0F0F, 0xF0F0, 0x1234, 0xBEEF]:
                    m = machine(mod, k={2: mask}, xmm={17: pack(OLD), 3: pack(DATA), 4: pack(INDEX)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0x0A, 0x00, 0xCC]))
                    self.assertEqual(m.xmm[17], model(DATA, INDEX, OLD, mask, 0), mask)
                    m = machine(mod, k={2: mask}, xmm={17: pack(OLD), 3: pack(DATA), 4: pack(INDEX)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0x8A, 0x00, 0xCC]))
                    self.assertEqual(m.xmm[17], model(DATA, INDEX, OLD, mask, 1), mask)
                idx2 = [i * 17 & 0xFF for i in range(16)]
                m = machine(mod, k={2: 0xFFFF}, xmm={17: pack(OLD), 3: pack(DATA), 4: pack(idx2)})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0x0A, 0x00, 0xCC]))
                self.assertEqual(m.xmm[17], model(DATA, idx2, OLD, 0xFFFF, 0))
                m = machine(mod, k={2: 0xAAAA}, xmm={17: pack(DATA), 4: pack(INDEX)})
                m.step(dec(mod, [0x62, 0xE2, 0x75, 0x02, 0x00, 0xCC]))
                self.assertEqual(m.xmm[17], model(DATA, INDEX, DATA, 0xAAAA, 0))
                m = machine(mod, k={2: 0x5555}, xmm={17: pack(INDEX), 3: pack(DATA)})
                m.step(dec(mod, [0x62, 0xA2, 0x65, 0x0A, 0x00, 0xC9]))
                self.assertEqual(m.xmm[17], model(DATA, INDEX, INDEX, 0x5555, 0))
                m = machine(mod, k={5: 0x9009}, xmm={25: pack(OLD), 8: pack(DATA), 9: pack(INDEX)})
                m.step(dec(mod, [0x62, 0x42, 0x3D, 0x8D, 0x00, 0xC9]))
                self.assertEqual(m.xmm[25], model(DATA, INDEX, OLD, 0x9009, 1))
if __name__ == "__main__": unittest.main()
