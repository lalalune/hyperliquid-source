import sys, unittest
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

def machine(mod, k=None, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

def rol(v, rot):
    rot &= 63
    return ((v << rot) | (v >> ((64 - rot) & 63))) & 0xFFFFFFFFFFFFFFFF if rot else v & 0xFFFFFFFFFFFFFFFF

DATA = [0x123456789ABCDEF0, 0x8000000000000001, 0x0000000000000000, 0xFFFFFFFFFFFFFFFF]
COUNT = [5, 63, 64, 255]
OLD = [0xA000000000000001, 0xA000000000000002, 0xA000000000000003, 0xA000000000000004]
def model(data, count, old, mask, z):
    out = []
    for i in range(4):
        if mask >> i & 1: out.append(rol(data[i], count[i]))
        elif z: out.append(0)
        else: out.append(old[i] & 0xFFFFFFFFFFFFFFFF)
    return pack(out)

class MaskedReg256DestAbove15Vprolvq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0xD5, 0x2A, 0x15, 0xCC], 17, ("x", 4), 5 | 2 << 5, 6), ([0x62, 0xE2, 0xD5, 0xAA, 0x15, 0xCC], 17, ("x", 4), 5 | 2 << 5 | 1 << 8, 6), ([0x62, 0x22, 0xDD, 0xA7, 0x15, 0xFD], 31, ("x", 21), 20 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE2, 0xFD, 0x29, 0x15, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0x82, 0x85, 0x22, 0x15, 0xCF], 17, ("x", 31), 31 | 2 << 5, 6), ([0x62, 0x42, 0xFD, 0x23, 0x15, 0xC0], 24, ("x", 8), 16 | 3 << 5, 6), ([0x62, 0x42, 0xB5, 0xAD, 0x15, 0xCA], 25, ("x", 10), 9 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA2, 0xF5, 0x26, 0x15, 0xE2], 20, ("x", 18), 17 | 6 << 5, 6), ([0x62, 0xA2, 0xF5, 0x22, 0x15, 0xC9], 17, ("x", 17), 17 | 2 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vprolvq", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0xD5, 0x2A, 0x15, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xEA), (2, 0x55), (2, 0xD4), (2, 0xD6), (2, 0xD7), (2, 0xD1), (3, 0x0A), (3, 0x6A), (3, 0x4A), (3, 0x3A), (3, 0x28), (3, 0xA8), (4, 0x14), (4, 0x16), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in range(16):
                    m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 5: pack(DATA), 4: pack(COUNT)})
                    m.step(dec(mod, [0x62, 0xE2, 0xD5, 0x2A, 0x15, 0xCC]))
                    self.assertEqual(m.zmm[17], model(DATA, COUNT, OLD, mask, 0), mask)
                    self.assertEqual(m.xmm[17], model(DATA, COUNT, OLD, mask, 0) & ((1 << 128) - 1), mask)
                    m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 5: pack(DATA), 4: pack(COUNT)})
                    m.step(dec(mod, [0x62, 0xE2, 0xD5, 0xAA, 0x15, 0xCC]))
                    self.assertEqual(m.zmm[17], model(DATA, COUNT, OLD, mask, 1), mask)
                for cnt in ([0, 1, 63, 64], [65, 255, 0, 1]):
                    m = machine(mod, k={2: 0xF}, ymm={17: pack(OLD), 5: pack(DATA), 4: pack(cnt)})
                    m.step(dec(mod, [0x62, 0xE2, 0xD5, 0x2A, 0x15, 0xCC]))
                    self.assertEqual(m.zmm[17], model(DATA, cnt, OLD, 0xF, 0), cnt)
                m = machine(mod, k={2: 0xA}, ymm={17: pack(DATA), 4: pack(COUNT)})
                m.step(dec(mod, [0x62, 0xE2, 0xF5, 0x22, 0x15, 0xCC]))
                self.assertEqual(m.zmm[17], model(DATA, COUNT, DATA, 0xA, 0))
                m = machine(mod, k={2: 0x5}, ymm={17: pack(COUNT), 5: pack(DATA)})
                m.step(dec(mod, [0x62, 0xA2, 0xD5, 0x2A, 0x15, 0xC9]))
                self.assertEqual(m.zmm[17], model(DATA, COUNT, COUNT, 0x5, 0))
                m = machine(mod, k={2: 0xF}, ymm={17: pack(DATA)})
                m.step(dec(mod, [0x62, 0xA2, 0xF5, 0x22, 0x15, 0xC9]))
                self.assertEqual(m.zmm[17], model(DATA, DATA, DATA, 0xF, 0))
                m = machine(mod, k={5: 0x9}, ymm={25: pack(OLD), 9: pack(DATA), 10: pack(COUNT)})
                m.step(dec(mod, [0x62, 0x42, 0xB5, 0xAD, 0x15, 0xCA]))
                self.assertEqual(m.zmm[25], model(DATA, COUNT, OLD, 0x9, 1))
if __name__ == "__main__": unittest.main()
