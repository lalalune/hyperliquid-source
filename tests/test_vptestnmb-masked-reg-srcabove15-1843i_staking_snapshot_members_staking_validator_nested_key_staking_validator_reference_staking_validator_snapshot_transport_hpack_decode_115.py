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
        out |= (v & 0xFF) << (8 * i)
    return out

def model(a_vals, b_vals, mask):
    result = 0
    for i, (a, b) in enumerate(zip(a_vals, b_vals)):
        if a & b == 0:
            result |= 1 << i
    return result & mask & 0xFFFF

class MaskedRegSrcAbove15Vptestnmb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF2, 0x76, 0x02, 0x26, 0xCB], 1, ("x", 3), 17 | 2 << 5, 6),
                    ([0x62, 0xB2, 0x06, 0x07, 0x26, 0xDB], 3, ("x", 19), 31 | 7 << 5, 6),
                    ([0x62, 0xF2, 0x7E, 0x01, 0x26, 0xF8], 7, ("x", 0), 16 | 1 << 5, 6),
                    ([0x62, 0x92, 0x76, 0x03, 0x26, 0xD7], 2, ("x", 31), 17 | 3 << 5, 6),
                    ([0x62, 0xD2, 0x76, 0x04, 0x26, 0xC8], 1, ("x", 8), 17 | 4 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vptestnmb", ("k", a), b, 16, cc, size))
                base = [0x62, 0xF2, 0x76, 0x02, 0x26, 0xCB]
                bad = []
                for idx, val in [(1, 0x72), (1, 0xE2), (1, 0xFA), (1, 0xF1), (1, 0xF3), (1, 0xF0),
                                 (2, 0xF6), (2, 0x72), (2, 0x75), (2, 0x74), (2, 0x77),
                                 (3, 0x82), (3, 0x22), (3, 0x42), (3, 0x62), (3, 0x12), (3, 0x0A), (3, 0x00),
                                 (4, 0x27), (4, 0x28), (4, 0x25),
                                 (5, 0x48)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                a_vals = [0xAA, 0xF0, 0, 0x12, 0xFF, 0x0F, 0x33, 0x55] * 2
                b_vals = [0x55, 0x0F, 0xFF, 0x12, 0, 0xF0, 0xCC, 0xAA] * 2
                for mask in [0, 1, 2, 3, 7, 0xF, 0xFF, 0xF7F7, 0xFFFF]:
                    m = machine(mod, k={1: 0xFFFF, 2: mask},
                                xmm={17: pack(a_vals), 3: pack(b_vals)})
                    m.step(dec(mod, [0x62, 0xF2, 0x76, 0x02, 0x26, 0xCB]))
                    self.assertEqual(m.k[1], model(a_vals, b_vals, mask), mask)
                a2 = [0xFF] * 16
                b2 = [0] * 16
                for preset in [0, 1, 5, 0xFF, 0xF0F0, 0xFFFF]:
                    m = machine(mod, k={1: preset},
                                xmm={17: pack(a2), 0: pack(b2)})
                    # k1{k1}, xmm17, xmm0
                    m.step(dec(mod, [0x62, 0xF2, 0x76, 0x01, 0x26, 0xC8]))
                    self.assertEqual(m.k[1], model(a2, b2, preset), preset)
                # src1 xmm31 / xmm16 endpoints
                m = machine(mod, k={7: 0xFFFF}, xmm={31: pack(a_vals), 3: pack(b_vals)})
                m.step(dec(mod, [0x62, 0xF2, 0x06, 0x07, 0x26, 0xCB]))
                self.assertEqual(m.k[1], model(a_vals, b_vals, 0xFFFF))
if __name__ == "__main__":
    unittest.main()
