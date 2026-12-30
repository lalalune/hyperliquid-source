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

def model(a, b, mask, z):
    return pack([b[i] if mask >> i & 1 else (0 if z else a[i]) for i in range(16)])

class MaskedRegDestAbove15Vpblendmb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x65, 0x8A, 0x66, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6),
                    ([0x62, 0xE2, 0x65, 0x02, 0x66, 0xCC], 17, ("x", 4), 19 | 2 << 5, 6),
                    ([0x62, 0x02, 0x7D, 0x87, 0x66, 0xFF], 31, ("x", 31), 16 | 7 << 5 | 1 << 8, 6),
                    ([0x62, 0xE2, 0x05, 0x89, 0x66, 0xC0], 16, ("x", 0), 15 | 1 << 5 | 1 << 8, 6),
                    ([0x62, 0x02, 0x75, 0x03, 0x66, 0xC7], 24, ("x", 31), 17 | 3 << 5, 6),
                    ([0x62, 0x42, 0x05, 0x85, 0x66, 0xC8], 25, ("x", 8), 31 | 5 << 5 | 1 << 8, 6),
                    ([0x62, 0xA2, 0x7D, 0x06, 0x66, 0xE0], 20, ("x", 16), 16 | 6 << 5, 6),
                    ([0x62, 0xC2, 0x6D, 0x8C, 0x66, 0xD1], 18, ("x", 9), 2 | 4 << 5 | 1 << 8, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpblendmb", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE2, 0x65, 0x8A, 0x66, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xEA),
                                 (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67),
                                 (3, 0xCA), (3, 0xAA), (3, 0x9A), (3, 0x88), (3, 0x0A),
                                 (4, 0x12), (4, 0x65), (4, 0xFF),
                                 (5, 0x4C), (5, 0x0C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                a = list(range(0xA0, 0xB0))
                b = list(range(0x50, 0x60))
                old = [0xEE] * 16
                for mask in (0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00):
                    m = machine(mod, k={2: mask}, xmm={17: pack(old), 19: pack(a), 4: pack(b)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0x02, 0x66, 0xCC]))
                    self.assertEqual(m.xmm[17], model(a, b, mask, 0), mask)
                    m = machine(mod, k={2: mask}, xmm={17: pack(old), 3: pack(a), 4: pack(b)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0x8A, 0x66, 0xCC]))
                    self.assertEqual(m.xmm[17], model(a, b, mask, 1), mask)
                # dest aliases src2, and dest aliases src1 (merging src1 above 15)
                m = machine(mod, k={2: 0x5555}, xmm={17: pack(b), 19: pack(a)})
                m.step(dec(mod, [0x62, 0xA2, 0x65, 0x02, 0x66, 0xC9]))
                self.assertEqual(m.xmm[17], model(a, b, 0x5555, 0))
                m = machine(mod, k={2: 0x0F0F}, xmm={17: pack(a), 4: pack(b)})
                m.step(dec(mod, [0x62, 0xE2, 0x75, 0x02, 0x66, 0xCC]))
                self.assertEqual(m.xmm[17], model(a, b, 0x0F0F, 0))
                # src1 xmm31 / dest xmm25 zeroing endpoint, dest/src2 xmm31
                m = machine(mod, k={5: 0xAAAA}, xmm={25: pack(old), 31: pack(a), 8: pack(b)})
                m.step(dec(mod, [0x62, 0x42, 0x05, 0x85, 0x66, 0xC8]))
                self.assertEqual(m.xmm[25], model(a, b, 0xAAAA, 1))
                m = machine(mod, k={7: 0x8001}, xmm={31: pack(b), 16: pack(a)})
                m.step(dec(mod, [0x62, 0x02, 0x7D, 0x87, 0x66, 0xFF]))
                self.assertEqual(m.xmm[31], model(a, b, 0x8001, 1))
if __name__ == "__main__":
    unittest.main()
