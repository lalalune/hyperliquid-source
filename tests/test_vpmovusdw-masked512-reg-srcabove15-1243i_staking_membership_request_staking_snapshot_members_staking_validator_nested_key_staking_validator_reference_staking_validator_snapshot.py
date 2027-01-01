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
BITS = 16; LANES = 16; LMASK = 0xFFFF
def pack(vals, bits=16):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << bits) - 1)) << (bits * i)
    return out
S1 = [2779054081, 2779054354, 2779054627, 2779054900, 2779055173, 2779055446, 2779055719, 2779055992, 2779056265, 2779056538, 2779056811, 2779057084, 2779057357, 2779057630, 2779057903, 2779058176]
S2 = [3735912448, 3735912455, 3735912462, 3735912469, 3735912476, 3735912483, 3735912490, 3735912497, 3735912504, 3735912511, 3735912518, 3735912525, 3735912532, 3735912539, 3735912546, 3735912553]
OLD = [40960, 40963, 40966, 40969, 40972, 40975, 40978, 40981, 40984, 40987, 40990, 40993, 40996, 40999, 41002, 41005]
def model(src, old, mask, z):
    out = []
    for i in range(16):
        if mask >> i & 1:
            v = src[i] & 0xFFFFFFFF; v -= 1 << 32 if v >> 31 else 0
            out.append(0 if v < 0 else 0xFFFF if v > 0xFFFF else v)
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
class MaskedReg512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 126, 74, 19, 201], 1, ('x', 17), 2, 6), ([98, 226, 126, 202, 19, 201], 1, ('x', 17), 10, 6), ([98, 226, 126, 73, 19, 192], 0, ('x', 16), 1, 6), ([98, 98, 126, 207, 19, 207], 7, ('x', 25), 15, 6), ([98, 66, 126, 75, 19, 199], 15, ('x', 24), 3, 6), ([98, 194, 126, 204, 19, 224], 8, ('x', 20), 12, 6), ([98, 226, 126, 77, 19, 211], 3, ('x', 18), 5, 6), ([98, 66, 126, 206, 19, 244], 12, ('x', 30), 14, 6), ([98, 226, 126, 74, 19, 250], 2, ('x', 23), 2, 6), ([98, 194, 126, 201, 19, 193], 9, ('x', 16), 9, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovusdw", ("x", a), b, 32, cc, size))
                base = [98, 226, 126, 74, 19, 201]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 242), (1, 162), (1, 230), (1, 234), (2, 254), (2, 122), (2, 124), (2, 125), (2, 127), (2, 118), (2, 62), (2, 6), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 50), (4, 18), (4, 20), (4, 0), (4, 255), (5, 9), (5, 73), (5, 137)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 15420, 131071, 1048575, 5, 65280]:
                    m = machine(mod, k={2: mask}, zmm={1: pack(OLD) | (0xFF << 256), 17: pack(S2, 32)})
                    m.step(dec(mod, [98, 226, 126, 74, 19, 201]))
                    self.assertEqual(m.zmm[1], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[1], model(S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={1: pack(OLD) | (0xFF << 256), 17: pack(S2, 32)})
                    m.step(dec(mod, [98, 226, 126, 202, 19, 201]))
                    self.assertEqual(m.zmm[1], model(S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xf0f0}, zmm={7: pack(OLD), 25: pack(S1, 32)})
                m.step(dec(mod, [98, 98, 126, 207, 19, 207]))
                self.assertEqual(m.zmm[7], model(S1, OLD, 0xf0f0, 1))
                m = machine(mod, k={1: 0x3c3c}, zmm={0: pack(OLD), 16: pack(S1, 32)})
                m.step(dec(mod, [98, 226, 126, 73, 19, 192]))
                self.assertEqual(m.zmm[0], model(S1, OLD, 0x3c3c, 0))
                m = machine(mod, k={3: 0x8181}, zmm={15: pack(OLD), 24: pack(S2, 32)})
                m.step(dec(mod, [98, 66, 126, 75, 19, 199]))
                self.assertEqual(m.zmm[15], model(S2, OLD, 0x8181, 0))
    def test_anchors(self):
        # unsigned saturation: -5 -> 0, 0x12345678 -> 0xFFFF, 0xBEEF stays
        for mod in MODULES:
            m = machine(mod, k={2: 0b111}, zmm={1: pack(OLD) | (0xFF << 256), 17: pack([0xFFFFFFFB, 0x12345678, 0x0000BEEF] + S2[3:], 32)})
            m.step(dec(mod, [98, 226, 126, 74, 19, 201]))
            self.assertEqual([m.zmm[1] >> (16*i) & 0xFFFF for i in range(4)], [0x0000, 0xFFFF, 0xBEEF, OLD[3]])
            self.assertLess(m.zmm[1], 1 << 256)
            m = machine(mod, k={2: 1 << 15}, zmm={1: pack(OLD) | (0xFF << 256), 17: pack(S2, 32)})
            m.step(dec(mod, [98, 226, 126, 202, 19, 201]))
            self.assertEqual(m.zmm[1], model(S2, OLD, 1 << 15, 1))
if __name__ == "__main__": unittest.main()
