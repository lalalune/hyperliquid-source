import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
MODULES = [staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115]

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

def pack16(vals):
    out = 0
    for i, v in enumerate(vals):
        out |= (v & 0xFFFF) << (16 * i)
    return out

def model(a, b, old, mask, z):
    out = 0
    for i in range(16):
        if mask >> i & 1:
            lane = max(-128, min(127, (a if i < 8 else b)[i & 7])) & 0xFF
        elif z:
            lane = 0
        else:
            lane = (old >> (8 * i)) & 0xFF
        out |= lane << (8 * i)
    return out

class MaskedRegDestAbove15Vpacksswb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x65, 0x0A, 0x63, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6),
                    ([0x62, 0x21, 0x7D, 0x0F, 0x63, 0xFB], 31, ("x", 19), 0 | 7 << 5, 6),
                    ([0x62, 0xE1, 0x05, 0x09, 0x63, 0xC0], 16, ("x", 0), 15 | 1 << 5, 6),
                    ([0x62, 0xE1, 0x65, 0x8A, 0x63, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6),
                    ([0x62, 0x01, 0x75, 0x03, 0x63, 0xC7], 24, ("x", 31), 17 | 3 << 5, 6),
                    ([0x62, 0x41, 0x05, 0x85, 0x63, 0xC8], 25, ("x", 8), 31 | 5 << 5 | 1 << 8, 6),
                    ([0x62, 0xA1, 0x7D, 0x06, 0x63, 0xE0], 20, ("x", 16), 16 | 6 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpacksswb", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE1, 0x65, 0x0A, 0x63, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE9),
                                 (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67),
                                 (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (3, 0x88),
                                 (4, 0x13), (4, 0xA3), (4, 0xFF),
                                 (5, 0x4C), (5, 0x0C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                a = [0, 1, -1, 127, 128, -128, -129, 32767]
                b = [-32768, 255, -255, 100, -100, 42, -42, 1000]
                old = int.from_bytes(bytes(range(0xA0, 0xB0)), "little")
                for mask in (0, 0xFFFF, 0x00FF, 0xFF00, 0xAAAA, 0x5555, 0x1234, 0x8001):
                    m = machine(mod, k={2: mask},
                                xmm={17: old, 3: pack16(a), 4: pack16(b)})
                    m.step(dec(mod, [0x62, 0xE1, 0x65, 0x0A, 0x63, 0xCC]))
                    self.assertEqual(m.xmm[17], model(a, b, old, mask, 0), hex(mask))
                    m = machine(mod, k={2: mask},
                                xmm={17: old, 3: pack16(a), 4: pack16(b)})
                    m.step(dec(mod, [0x62, 0xE1, 0x65, 0x8A, 0x63, 0xCC]))
                    self.assertEqual(m.xmm[17], model(a, b, old, mask, 1), hex(mask))
                # dest aliases src2 (xmm17) and src1 (xmm17)
                m = machine(mod, k={2: 0xFFFF}, xmm={17: pack16(b), 3: pack16(a)})
                m.step(dec(mod, [0x62, 0xA1, 0x65, 0x0A, 0x63, 0xC9]))
                self.assertEqual(m.xmm[17], model(a, b, pack16(b), 0xFFFF, 0))
                m = machine(mod, k={2: 0x0FF0}, xmm={17: pack16(a), 4: pack16(b)})
                m.step(dec(mod, [0x62, 0xE1, 0x75, 0x02, 0x63, 0xCC]))
                self.assertEqual(m.xmm[17], model(a, b, pack16(a), 0x0FF0, 0))
                # src1 xmm31 / dest xmm25 zeroing endpoint
                m = machine(mod, k={5: 0xFF00}, xmm={25: old, 31: pack16(a), 8: pack16(b)})
                m.step(dec(mod, [0x62, 0x41, 0x05, 0x85, 0x63, 0xC8]))
                self.assertEqual(m.xmm[25], model(a, b, old, 0xFF00, 1))
if __name__ == "__main__":
    unittest.main()
