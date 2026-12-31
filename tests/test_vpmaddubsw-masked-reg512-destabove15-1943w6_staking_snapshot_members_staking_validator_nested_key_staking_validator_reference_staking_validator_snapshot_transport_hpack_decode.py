import sys, unittest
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
def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m
BITS = 16; LANES = 32; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [65535, 65535, 257, 32769, 0, 65280, 10729, 33806, 57139, 14936, 38269, 61602, 19399, 42732, 273, 23606, 46939, 4736, 28069, 51402, 9199, 32276, 55609, 13406, 36739, 60072, 17869, 41202, 64279, 22076, 45409, 3206]
S2 = [32639, 32896, 65281, 32640, 32896, 128, 45318, 52795, 60272, 2213, 9690, 16911, 24388, 31865, 39342, 46819, 54040, 61517, 3458, 10935, 18412, 25633, 33110, 40587, 48064, 55541, 62762, 4703, 12180, 19657, 27134, 34355]
OLD = [7, 12352, 24697, 37042, 49387, 61732, 8541, 20886, 33231, 45576, 57921, 4730, 17075, 29420, 41765, 54110, 919, 13264, 25609, 37954, 50299, 62644, 9453, 21798, 34143, 46488, 58833, 5642, 17987, 30332, 42677, 55022]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            a = s1[lane]; b = s2[lane]
            b0 = b & 0xFF; b1 = (b >> 8) & 0xFF
            if b0 >= 128: b0 -= 256
            if b1 >= 128: b1 -= 256
            out.append(max(-32768, min(32767, (a & 0xFF) * b0 + ((a >> 8) & 0xFF) * b1)) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 226, 85, 74, 4, 204], 17, ('x', 4), 82, 6), ([98, 226, 85, 202, 4, 204], 17, ('x', 4), 90, 6), ([98, 34, 93, 199, 4, 252], 31, ('x', 20), 335, 6), ([98, 226, 125, 73, 4, 192], 16, ('x', 0), 1, 6), ([98, 130, 85, 74, 4, 207], 17, ('x', 31), 82, 6), ([98, 34, 125, 67, 4, 192], 24, ('x', 16), 259, 6), ([98, 66, 53, 205, 4, 201], 25, ('x', 9), 157, 6), ([98, 162, 117, 70, 4, 225], 20, ('x', 17), 278, 6), ([98, 162, 117, 66, 4, 201], 17, ('x', 17), 274, 6), ([98, 2, 101, 76, 4, 244], 30, ('x', 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmaddubsw", ("x", a), b, 64, cc, size))
                base = [98, 226, 85, 74, 4, 204]
                bad = []
                for idx, val in [(1, 242), (1, 224), (1, 227), (1, 227), (1, 234), (1, 230), (2, 213), (2, 84), (2, 86), (2, 87), (2, 81), (3, 10), (3, 42), (3, 106), (3, 90), (3, 72), (4, 251), (4, 254), (4, 0), (4, 255), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 12297829382473034410, 6148914691236517205, 2147483649, 267390960, 8589934591, 1099511627775]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 85, 74, 4, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 85, 202, 4, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0b0b0b0b0b0b0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 117, 66, 4, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0b0b0b0b0b0b0b0, 0))
                m = machine(mod, k={5: 0xc0c0c0c0c0c0c0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 66, 53, 205, 4, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0c0c0c0c0c0c0c0, 1))
                m = machine(mod, k={7: 0xf0f0f0f0f0f0f0f0}, zmm={31: pack(OLD), 20: pack(S1)})
                m.step(dec(mod, [98, 34, 93, 199, 4, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0f0f0f0f0f0f0f0, 1))
if __name__ == "__main__": unittest.main()
