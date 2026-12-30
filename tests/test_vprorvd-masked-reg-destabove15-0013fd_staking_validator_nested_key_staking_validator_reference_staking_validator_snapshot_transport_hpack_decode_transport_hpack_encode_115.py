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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

def ror(v, rot):
    rot &= 31
    return ((v >> rot) | (v << ((32 - rot) & 31))) & 0xFFFFFFFF if rot else v & 0xFFFFFFFF

def model(src, count, old, mask, z):
    return pack([ror(src[i], count[i]) if mask >> i & 1 else (0 if z else old[i]) for i in range(4)])

class MaskedRegDestAbove15Vprorvd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x5D, 0x0A, 0x14, 0xCD], 17, ("x", 5), 4 | 2 << 5, 6),
                    ([0x62, 0x22, 0x65, 0x87, 0x14, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6),
                    ([0x62, 0xE2, 0x7D, 0x09, 0x14, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6),
                    ([0x62, 0xE2, 0x5D, 0x8A, 0x14, 0xCD], 17, ("x", 5), 4 | 2 << 5 | 1 << 8, 6),
                    ([0x62, 0x02, 0x05, 0x03, 0x14, 0xC7], 24, ("x", 31), 31 | 3 << 5, 6),
                    ([0x62, 0x42, 0x3D, 0x8D, 0x14, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6),
                    ([0x62, 0xA2, 0x7D, 0x06, 0x14, 0xE1], 20, ("x", 17), 16 | 6 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vprorvd", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE2, 0x5D, 0x0A, 0x14, 0xCD]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xEA),
                                 (2, 0xDD), (2, 0x5C), (2, 0x5E), (2, 0x5F), (2, 0x59),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (3, 0x88),
                                 (4, 0x15), (4, 0x13), (4, 0xFF),
                                 (5, 0x8D), (5, 0x4D), (5, 0x0D)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                src = [0x12345678, 0x80000001, 0xDEADBEEF, 0x00000001]
                count = [36, 1, 40, 63]
                old = [0xA0000001, 0xA0000002, 0xA0000003, 0xA0000004]
                for mask in range(16):
                    m = machine(mod, k={2: mask}, xmm={17: pack(old), 4: pack(src), 5: pack(count)})
                    m.step(dec(mod, [0x62, 0xE2, 0x5D, 0x0A, 0x14, 0xCD]))
                    self.assertEqual(m.xmm[17], model(src, count, old, mask, 0), mask)
                    m = machine(mod, k={2: mask}, xmm={17: pack(old), 4: pack(src), 5: pack(count)})
                    m.step(dec(mod, [0x62, 0xE2, 0x5D, 0x8A, 0x14, 0xCD]))
                    self.assertEqual(m.xmm[17], model(src, count, old, mask, 1), mask)
                m = machine(mod, k={2: 0x5}, xmm={17: pack(src), 5: pack(count)})
                m.step(dec(mod, [0x62, 0xE2, 0x75, 0x02, 0x14, 0xCD]))
                self.assertEqual(m.xmm[17], model(src, count, src, 0x5, 0))
                m = machine(mod, k={2: 0xA}, xmm={17: pack(count), 4: pack(src)})
                m.step(dec(mod, [0x62, 0xA2, 0x5D, 0x0A, 0x14, 0xC9]))
                self.assertEqual(m.xmm[17], model(src, count, count, 0xA, 0))
                m = machine(mod, k={5: 0x5}, xmm={25: pack(old), 8: pack(src), 9: pack(count)})
                m.step(dec(mod, [0x62, 0x42, 0x3D, 0x8D, 0x14, 0xC9]))
                self.assertEqual(m.xmm[25], model(src, count, old, 0x5, 1))
if __name__ == "__main__": unittest.main()
