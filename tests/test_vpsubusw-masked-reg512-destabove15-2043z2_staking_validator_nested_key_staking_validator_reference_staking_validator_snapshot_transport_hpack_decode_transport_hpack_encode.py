import sys, unittest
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
S1 = [65535, 0, 32768, 16957, 21056, 25155, 29254, 33353, 37452, 41551, 45650, 49749, 53848, 57947, 62046, 609, 4708, 8807, 12906, 17005, 21104, 25203, 29302, 33401, 37500, 41599, 45698, 49797, 53896, 57995, 62094, 657]
S2 = [0, 65535, 32768, 24830, 33021, 41212, 49403, 57594, 249, 8440, 16631, 24822, 33013, 41204, 49395, 57586, 241, 8432, 16623, 24814, 33005, 41196, 49387, 57578, 233, 8424, 16615, 24806, 32997, 41188, 49379, 57570]
OLD = [61440, 61183, 60926, 60669, 60412, 60155, 59898, 59641, 59384, 59127, 58870, 58613, 58356, 58099, 57842, 57585, 57328, 57071, 56814, 56557, 56300, 56043, 55786, 55529, 55272, 55015, 54758, 54501, 54244, 53987, 53730, 53473]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append(max(s1[lane] - s2[lane], 0))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 225, 85, 74, 217, 204], 17, ('x', 4), 82, 6), ([98, 225, 85, 202, 217, 204], 17, ('x', 4), 90, 6), ([98, 33, 125, 199, 217, 252], 31, ('x', 20), 271, 6), ([98, 225, 125, 73, 217, 192], 16, ('x', 0), 1, 6), ([98, 129, 85, 74, 217, 207], 17, ('x', 31), 82, 6), ([98, 33, 125, 67, 217, 192], 24, ('x', 16), 259, 6), ([98, 65, 53, 205, 217, 201], 25, ('x', 9), 157, 6), ([98, 161, 117, 70, 217, 225], 20, ('x', 17), 278, 6), ([98, 161, 117, 66, 217, 201], 17, ('x', 17), 274, 6), ([98, 1, 101, 76, 217, 244], 30, ('x', 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsubusw", ("x", a), b, 64, cc, size))
                base = [98, 225, 85, 74, 217, 204]
                bad = []
                for idx, val in [(1, 241), (1, 224), (1, 226), (1, 227), (1, 233), (1, 229), (2, 213), (2, 84), (2, 86), (2, 87), (2, 81), (3, 10), (3, 42), (3, 106), (3, 90), (3, 72), (4, 0), (4, 254), (4, 97), (4, 255), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 267390960, 8589934591, 1099511627775]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 85, 74, 217, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 85, 202, 217, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0b0b0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 161, 117, 66, 217, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0b0b0b0, 0))
                m = machine(mod, k={5: 0xc0c0c0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 65, 53, 205, 217, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0c0c0c0, 1))
                m = machine(mod, k={7: 0xf0f0f0f0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 33, 125, 199, 217, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0f0f0f0, 1))
if __name__ == "__main__": unittest.main()
