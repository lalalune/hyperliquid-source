import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
MODULES = [staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115]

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

DATA = [0x3FF0000000000000, 0xC004000000000000]
OLD = [0xA000000000000001, 0xA000000000000002]

def model(data, old, mask, z):
    packed = [data[i] for i in range(2) if mask >> i & 1]
    out = []
    for i in range(2):
        if i < len(packed): out.append(packed[i])
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)

class MaskedRegDestAbove15Vcompresspd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xB2, 0xFD, 0x0A, 0x8A, 0xD9], 17, ("x", 3), 2 << 5, 6),
                    ([0x62, 0x82, 0xFD, 0x8F, 0x8A, 0xE7], 31, ("x", 20), 7 << 5 | 1 << 8, 6),
                    ([0x62, 0xB2, 0xFD, 0x09, 0x8A, 0xC0], 16, ("x", 0), 1 << 5, 6),
                    ([0x62, 0xB2, 0xFD, 0x8A, 0x8A, 0xD9], 17, ("x", 3), 2 << 5 | 1 << 8, 6),
                    ([0x62, 0x12, 0xFD, 0x0B, 0x8A, 0xF8], 24, ("x", 15), 3 << 5, 6),
                    ([0x62, 0x12, 0xFD, 0x8D, 0x8A, 0xC1], 25, ("x", 8), 5 << 5 | 1 << 8, 6),
                    ([0x62, 0x22, 0xFD, 0x0E, 0x8A, 0xFC], 20, ("x", 31), 6 << 5, 6),
                    ([0x62, 0x82, 0xFD, 0x8C, 0x8A, 0xCD], 29, ("x", 17), 4 << 5 | 1 << 8, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vcompresspd", ("x", a), b, 16, cc, size))
                base = [0x62, 0xB2, 0xFD, 0x0A, 0x8A, 0xD9]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xB3), (1, 0xB1), (1, 0xB6), (1, 0xBA),
                                 (2, 0x7D), (2, 0xF5), (2, 0xF9), (2, 0xFC), (2, 0xFE), (2, 0xFF),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x02), (3, 0x08),
                                 (4, 0x8B), (4, 0x89), (4, 0xFF),
                                 (5, 0x59), (5, 0x19), (5, 0x99)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in range(4):
                    m = machine(mod, k={2: mask}, xmm={17: pack(OLD), 3: pack(DATA)})
                    m.step(dec(mod, [0x62, 0xB2, 0xFD, 0x0A, 0x8A, 0xD9]))
                    self.assertEqual(m.xmm[17], model(DATA, OLD, mask, 0), mask)
                    m = machine(mod, k={2: mask}, xmm={17: pack(OLD), 3: pack(DATA)})
                    m.step(dec(mod, [0x62, 0xB2, 0xFD, 0x8A, 0x8A, 0xD9]))
                    self.assertEqual(m.xmm[17], model(DATA, OLD, mask, 1), mask)
                m = machine(mod, k={2: 0xFC}, xmm={17: pack(OLD), 3: pack(DATA)})
                m.step(dec(mod, [0x62, 0xB2, 0xFD, 0x0A, 0x8A, 0xD9]))
                self.assertEqual(m.xmm[17], model(DATA, OLD, 0, 0))
                m = machine(mod, k={2: 0xFF}, xmm={17: pack(OLD), 3: pack(DATA)})
                m.step(dec(mod, [0x62, 0xB2, 0xFD, 0x8A, 0x8A, 0xD9]))
                self.assertEqual(m.xmm[17], model(DATA, OLD, 3, 1))
                m = machine(mod, k={2: 0x2}, xmm={17: pack(DATA)})
                m.step(dec(mod, [0x62, 0xA2, 0xFD, 0x0A, 0x8A, 0xC9]))
                self.assertEqual(m.xmm[17], model(DATA, DATA, 0x2, 0))
                m = machine(mod, k={5: 0x1}, xmm={25: pack(OLD), 8: pack(DATA)})
                m.step(dec(mod, [0x62, 0x12, 0xFD, 0x8D, 0x8A, 0xC1]))
                self.assertEqual(m.xmm[25], model(DATA, OLD, 0x1, 1))
if __name__ == "__main__": unittest.main()
