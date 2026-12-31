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
S1 = [0, 1, 31, 30, 34, 65507, 5, 5, 24, 31, 6, 13, 20, 27, 2, 9, 16, 23, 30, 5, 12, 19, 26, 1, 8, 15, 22, 29, 4, 11, 18, 25]
S2 = [40960, 41233, 41506, 41779, 42052, 42325, 42598, 42871, 43144, 43417, 43690, 43963, 44236, 44509, 44782, 45055, 45328, 45601, 45874, 46147, 46420, 46693, 46966, 47239, 47512, 47785, 48058, 48331, 48604, 48877, 49150, 49423]
OLD = [20480, 20737, 20994, 21251, 21508, 21765, 22022, 22279, 22536, 22793, 23050, 23307, 23564, 23821, 24078, 24335, 24592, 24849, 25106, 25363, 25620, 25877, 26134, 26391, 26648, 26905, 27162, 27419, 27676, 27933, 28190, 28447]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append(s2[s1[lane] & 31] & LMASK)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 226, 213, 74, 141, 204], 17, ('x', 4), 82, 6), ([98, 226, 213, 202, 141, 204], 17, ('x', 4), 90, 6), ([98, 34, 253, 199, 141, 252], 31, ('x', 20), 271, 6), ([98, 226, 253, 73, 141, 192], 16, ('x', 0), 1, 6), ([98, 130, 213, 74, 141, 207], 17, ('x', 31), 82, 6), ([98, 34, 253, 67, 141, 192], 24, ('x', 16), 259, 6), ([98, 66, 181, 205, 141, 201], 25, ('x', 9), 157, 6), ([98, 162, 245, 70, 141, 225], 20, ('x', 17), 278, 6), ([98, 162, 245, 66, 141, 201], 17, ('x', 17), 274, 6), ([98, 2, 229, 76, 141, 244], 30, ('x', 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermw", ("x", a), b, 64, cc, size))
                base = [98, 226, 213, 74, 141, 204]
                bad = []
                for idx, val in [(1, 242), (1, 224), (1, 225), (1, 227), (1, 234), (1, 230), (2, 85), (2, 212), (2, 214), (2, 215), (2, 209), (3, 10), (3, 42), (3, 106), (3, 90), (3, 72), (4, 140), (4, 142), (4, 0), (4, 255), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 4042322160, 8589934591, 1099511627775]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 213, 74, 141, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 213, 202, 141, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xbbbbbbbb}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 245, 66, 141, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xbbbbbbbb, 0))
                m = machine(mod, k={5: 0xcccccccc}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 66, 181, 205, 141, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xcccccccc, 1))
                m = machine(mod, k={7: 0xf0f0f0f0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S2)})
                m.step(dec(mod, [98, 34, 253, 199, 141, 252]))
                self.assertEqual(m.zmm[31], model(S1, S2, OLD, 0xf0f0f0f0, 1))
if __name__ == "__main__": unittest.main()
