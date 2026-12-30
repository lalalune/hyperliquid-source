import sys, unittest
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

TABLE = (1 << 0) | (1 << 5) | (1 << 63) | (1 << 64) | (1 << 127)
def model(index, table, mask, old):
    out = 0
    for lane in range(2):
        if mask >> lane & 1:
            sel = (index >> (64 * lane)) & 127
            bit = (table >> sel) & 1
        else:
            bit = (old >> lane) & 1
        out |= bit << lane
    return out

class MaskedRegFirstAbove15Vpshufbitqmb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF2, 0x75, 0x03, 0x8F, 0xD4], 17, 4, 2 | 3 << 3, 6),
                    ([0x62, 0xB2, 0x05, 0x01, 0x8F, 0xFC], 31, 20, 7 | 1 << 3, 6),
                    ([0x62, 0xF2, 0x7D, 0x02, 0x8F, 0xC8], 16, 0, 1 | 2 << 3, 6),
                    ([0x62, 0xF2, 0x7D, 0x02, 0x8F, 0xC0], 16, 0, 0 | 2 << 3, 6),
                    ([0x62, 0xD2, 0x35, 0x06, 0x8F, 0xE9], 25, 9, 5 | 6 << 3, 6),
                    ([0x62, 0xB2, 0x5D, 0x04, 0x8F, 0xD9], 20, 17, 3 | 4 << 3, 6),
                    ([0x62, 0x92, 0x75, 0x03, 0x8F, 0xD7], 17, 31, 2 | 3 << 3, 6),
                    ([0x62, 0xB2, 0x3D, 0x05, 0x8F, 0xE0], 24, 16, 4 | 5 << 3, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpshufbitqmb", ("x", a), ("x", b), 16, cc, size))
                base = [0x62, 0xF2, 0x75, 0x03, 0x8F, 0xD4]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xF1), (1, 0x72), (1, 0xE2),
                                 (2, 0xF5), (2, 0x74), (2, 0x76), (2, 0x77), (2, 0x71),
                                 (3, 0x83), (3, 0x23), (3, 0x43), (3, 0x63), (3, 0x13), (3, 0x0B), (3, 0x00),
                                 (4, 0x8E), (4, 0x90),
                                 (5, 0x94), (5, 0x54), (5, 0x14)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                index = 5 | (127 << 64)
                for mask in [0, 1, 2, 3, 0xFF]:
                    m = machine(mod, k={3: mask, 2: 0xFFFE}, xmm={17: index, 4: TABLE})
                    m.step(dec(mod, [0x62, 0xF2, 0x75, 0x03, 0x8F, 0xD4]))
                    self.assertEqual(m.k[2], model(index, TABLE, mask, 0xFFFE), mask)
                for sel0, sel1 in [(0, 64), (63, 1), (128, 255), (5, 6), (127, 0)]:
                    idx = sel0 | (sel1 << 64)
                    m = machine(mod, k={3: 3, 2: 0}, xmm={17: idx, 4: TABLE})
                    m.step(dec(mod, [0x62, 0xF2, 0x75, 0x03, 0x8F, 0xD4]))
                    self.assertEqual(m.k[2], model(idx, TABLE, 3, 0), (sel0, sel1))
                # dest aliases writemask k3: encode k3{k3}, xmm17, xmm4
                m = machine(mod, k={3: 1}, xmm={17: 5 | (0 << 64), 4: TABLE})
                m.step(dec(mod, [0x62, 0xF2, 0x75, 0x03, 0x8F, 0xDC]))
                self.assertEqual(m.k[3], model(5, TABLE, 1, 1))
                m = machine(mod, k={1: 3, 7: 0xFFFF}, xmm={31: 64 | (63 << 64), 20: TABLE})
                m.step(dec(mod, [0x62, 0xB2, 0x05, 0x01, 0x8F, 0xFC]))
                self.assertEqual(m.k[7], model(64 | (63 << 64), TABLE, 3, 0xFFFF))
if __name__ == "__main__": unittest.main()
