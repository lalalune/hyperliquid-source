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
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 126, 74, 19, 233], 17, ('x', 5), 2, 6), ([98, 178, 126, 202, 19, 233], 17, ('x', 5), 10, 6), ([98, 130, 126, 207, 19, 231], 31, ('x', 20), 15, 6), ([98, 178, 126, 73, 19, 192], 16, ('x', 0), 1, 6), ([98, 34, 126, 74, 19, 249], 17, ('x', 31), 2, 6), ([98, 130, 126, 75, 19, 192], 24, ('x', 16), 3, 6), ([98, 18, 126, 205, 19, 201], 25, ('x', 9), 13, 6), ([98, 162, 126, 78, 19, 204], 20, ('x', 17), 6, 6), ([98, 162, 126, 74, 19, 201], 17, ('x', 17), 2, 6), ([98, 2, 126, 76, 19, 230], 30, ('x', 28), 4, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovusdw", ("x", a), b, 32, cc, size))
                base = [98, 178, 126, 74, 19, 233]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (2, 254), (2, 122), (2, 124), (2, 125), (2, 127), (2, 118), (2, 62), (2, 6), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 51), (4, 35), (4, 18), (4, 20), (4, 0), (4, 255), (5, 41), (5, 105), (5, 169)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 15420, 131071, 1048575, 5, 65280]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 256), 5: pack(S2, 32)})
                    m.step(dec(mod, [98, 178, 126, 74, 19, 233]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 256), 5: pack(S2, 32)})
                    m.step(dec(mod, [98, 178, 126, 202, 19, 233]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0b0}, zmm={17: pack(S1, 32)})
                m.step(dec(mod, [98, 162, 126, 74, 19, 201]))
                self.assertEqual(m.zmm[17], model(S1, [(pack(S1, 32) >> (16*i)) & 0xFFFF for i in range(16)], 0xb0b0, 0))
                m = machine(mod, k={5: 0xc0c0}, zmm={25: pack(OLD), 9: pack(S2, 32)})
                m.step(dec(mod, [98, 18, 126, 205, 19, 201]))
                self.assertEqual(m.zmm[25], model(S2, OLD, 0xc0c0, 1))
                m = machine(mod, k={7: 0xf0f0}, zmm={31: pack(OLD), 20: pack(S1, 32)})
                m.step(dec(mod, [98, 130, 126, 207, 19, 231]))
                self.assertEqual(m.zmm[31], model(S1, OLD, 0xf0f0, 1))
    def test_anchors(self):
        # unsigned saturation: -5 -> 0, 0x12345678 -> 0xFFFF, 0xBEEF stays
        for mod in MODULES:
            m = machine(mod, k={2: 0b111}, zmm={17: pack(OLD) | (0xFF << 256), 5: pack([0xFFFFFFFB, 0x12345678, 0x0000BEEF] + S2[3:], 32)})
            m.step(dec(mod, [98, 178, 126, 74, 19, 233]))
            self.assertEqual([m.zmm[17] >> (16*i) & 0xFFFF for i in range(4)], [0x0000, 0xFFFF, 0xBEEF, OLD[3]])
            self.assertLess(m.zmm[17], 1 << 256)
            m = machine(mod, k={2: 1 << 15}, zmm={17: pack(OLD) | (0xFF << 256), 5: pack(S2, 32)})
            m.step(dec(mod, [98, 178, 126, 202, 19, 233]))
            self.assertEqual(m.zmm[17], model(S2, OLD, 1 << 15, 1))
if __name__ == "__main__": unittest.main()
