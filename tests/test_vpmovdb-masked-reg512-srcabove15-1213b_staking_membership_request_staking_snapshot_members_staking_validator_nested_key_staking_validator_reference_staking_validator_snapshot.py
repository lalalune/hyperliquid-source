import sys, unittest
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
def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m
def pack(vals, bits):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << bits) - 1)) << (bits * i)
    return out
S1 = [0xDEADBEEF + i for i in range(16)]
S2 = [0x12345600 + i for i in range(16)]
OLD = [0xA0 + i for i in range(16)]
def model(src, old, mask, z):
    return pack([(src[i] & 0xFF) if mask >> i & 1 else (0 if z else old[i]) for i in range(16)], 8)
class MaskedReg512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 126, 74, 49, 201], 1, ('x', 17), 2, 6), ([98, 66, 126, 203, 49, 248], 8, ('x', 31), 11, 6), ([98, 226, 126, 73, 49, 192], 0, ('x', 16), 1, 6), ([98, 194, 126, 79, 49, 231], 15, ('x', 20), 7, 6), ([98, 66, 126, 205, 49, 193], 9, ('x', 24), 13, 6), ([98, 98, 126, 76, 49, 226], 2, ('x', 28), 4, 6), ([98, 194, 126, 206, 49, 220], 12, ('x', 19), 14, 6), ([98, 98, 126, 74, 49, 245], 5, ('x', 30), 2, 6), ([98, 194, 126, 201, 49, 246], 14, ('x', 22), 9, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovdb", ("x", a), b, 16, cc, size))
                base = [98, 226, 126, 74, 49, 201]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 242), (1, 162), (1, 234), (1, 230), (2, 254), (2, 122), (2, 118), (2, 124), (2, 125), (2, 127), (3, 10), (3, 42), (3, 106), (3, 90), (3, 66), (3, 72), (4, 48), (4, 50), (4, 51), (4, 0), (4, 255), (5, 9), (5, 73), (5, 137)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 61680, 131071, 5, 65280, 256]:
                    m = machine(mod, k={2: mask}, zmm={1: pack(OLD, 8) | (0xFF << 128), 17: pack(S2, 32)})
                    m.step(dec(mod, [98, 226, 126, 74, 49, 201]))
                    self.assertEqual(m.zmm[1], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[1], model(S2, OLD, mask, 0), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={1: pack(OLD, 8) | (0xFF << 128), 17: pack(S2, 32)})
                    m.step(dec(mod, [98, 226, 126, 202, 49, 201]))
                    self.assertEqual(m.zmm[1], model(S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={3: 0xB0B0}, zmm={8: pack(OLD, 8), 31: pack(S1, 32)})
                m.step(dec(mod, [98, 66, 126, 203, 49, 248]))
                self.assertEqual(m.zmm[8], model(S1, OLD, 0xB0B0, 1))
                m = machine(mod, k={1: 0x8001}, zmm={0: pack(OLD, 8), 16: pack(S1, 32)})
                m.step(dec(mod, [98, 226, 126, 73, 49, 192]))
                self.assertEqual(m.zmm[0], model(S1, OLD, 0x8001, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0b101}, zmm={1: pack(OLD, 8) | (0xFF << 128), 17: pack([0xDEADBEEF, 0x12345678, 0x00010002] + S2[3:], 32)})
            m.step(dec(mod, [98, 226, 126, 74, 49, 201]))
            self.assertEqual([m.zmm[1] >> (8*i) & 0xFF for i in range(4)], [0xEF, OLD[1], 0x02, OLD[3]])
            self.assertLess(m.zmm[1], 1 << 128)
            m = machine(mod, k={2: 1 << 15}, zmm={1: pack(OLD, 8) | (0xFF << 128), 17: pack(S2, 32)})
            m.step(dec(mod, [98, 226, 126, 202, 49, 201]))
            self.assertEqual(m.zmm[1], (S2[15] & 0xFF) << (8*15))
if __name__ == "__main__": unittest.main()
