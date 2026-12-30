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
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out

S1 = [0xFFFF, 0x0000, 0x8000, 0x00FF, 0xFF00, 0x0F0F, 0xAAAA, 0x1234]
S2 = [0x0001, 0xFFFF, 0x8000, 0xFF00, 0x00FF, 0xF0F0, 0x5555, 0x0000]

def model(s1, s2, mask):
    out = 0
    for i in range(8):
        if s1[i] & s2[i]: out |= 1 << i
    return out & mask & 0xFF

class MaskedRegSrcAbove15Vptestmw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF2, 0xED, 0x02, 0x26, 0xCB], 1, ("x", 3), 18 | 2 << 5, 6),
                    ([0x62, 0xB2, 0xED, 0x0A, 0x26, 0xCB], 1, ("x", 19), 2 | 2 << 5, 6),
                    ([0x62, 0x92, 0x85, 0x06, 0x26, 0xFE], 7, ("x", 30), 31 | 6 << 5, 6),
                    ([0x62, 0xB2, 0xED, 0x02, 0x26, 0xCB], 1, ("x", 19), 18 | 2 << 5, 6),
                    ([0x62, 0xF2, 0xFD, 0x01, 0x26, 0xC0], 0, ("x", 0), 16 | 1 << 5, 6),
                    ([0x62, 0x92, 0x85, 0x0F, 0x26, 0xDF], 3, ("x", 31), 15 | 7 << 5, 6),
                    ([0x62, 0xD2, 0xBD, 0x03, 0x26, 0xD1], 2, ("x", 9), 24 | 3 << 5, 6),
                    ([0x62, 0xF2, 0xED, 0x01, 0x26, 0xCB], 1, ("x", 3), 18 | 1 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vptestmw", ("k", a), b, 16, cc, size))
                base = [0x62, 0xF2, 0xED, 0x02, 0x26, 0xCB]
                bad = []
                for idx, val in [(1, 0xF0), (1, 0xF1), (1, 0xF3), (1, 0xF6), (1, 0xFA),
                                 (1, 0x72), (1, 0xE2),
                                 (2, 0x6D), (2, 0xEE), (2, 0xEC), (2, 0xEF), (2, 0xE9),
                                 (3, 0x0A), (3, 0x00), (3, 0x82), (3, 0x22), (3, 0x42),
                                 (3, 0x62), (3, 0x12),
                                 (4, 0x27), (4, 0x25),
                                 (5, 0x4B), (5, 0x0B), (5, 0x8B)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                self.assertEqual(model(S1, S2, 0xFF), 0x05)
                for mask in range(256):
                    m = machine(mod, k={1: 0xFFFF, 2: mask}, xmm={18: pack(S1), 3: pack(S2)})
                    m.step(dec(mod, [0x62, 0xF2, 0xED, 0x02, 0x26, 0xCB]))
                    self.assertEqual(m.k[1], model(S1, S2, mask), mask)
                for mask in (0, 0xFF, 0xAAAA, 0xFFFFFFFF):
                    m = machine(mod, k={2: mask}, xmm={2: pack(S1), 19: pack(S2)})
                    m.step(dec(mod, [0x62, 0xB2, 0xED, 0x0A, 0x26, 0xCB]))
                    self.assertEqual(m.k[1], model(S1, S2, mask), mask)
                m = machine(mod, k={6: 0x0F, 7: 0xFFFF}, xmm={31: pack(S1), 30: pack(S2)})
                m.step(dec(mod, [0x62, 0x92, 0x85, 0x06, 0x26, 0xFE]))
                self.assertEqual(m.k[7], model(S1, S2, 0x0F))
                m = machine(mod, k={1: 0xFF}, xmm={18: pack(S1), 3: pack(S2)})
                m.step(dec(mod, [0x62, 0xF2, 0xED, 0x01, 0x26, 0xCB]))
                self.assertEqual(m.k[1], 0x05)
                m = machine(mod, k={1: 0x02}, xmm={18: pack(S1), 3: pack(S2)})
                m.step(dec(mod, [0x62, 0xF2, 0xED, 0x01, 0x26, 0xCB]))
                self.assertEqual(m.k[1], 0x00)
if __name__ == "__main__": unittest.main()
