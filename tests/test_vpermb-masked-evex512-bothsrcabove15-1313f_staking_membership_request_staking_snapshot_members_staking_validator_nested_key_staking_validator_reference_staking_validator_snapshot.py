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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
S1 = [0, 1, 63, 64, 65, 127, 128, 192, 255, 69, 5, 191, 192, 62, 126, 200, 91, 128, 165, 202, 239, 20, 57, 94, 131, 168, 205, 242, 23, 60, 97, 134, 171, 208, 245, 26, 63, 100, 137, 174, 211, 248, 29, 66, 103, 140, 177, 214, 251, 32, 69, 106, 143, 180, 217, 254, 35, 72, 109, 146, 183, 220, 1, 38]
S2 = [7, 10, 13, 16, 19, 22, 25, 28, 31, 34, 37, 40, 43, 46, 49, 52, 55, 58, 61, 64, 67, 70, 73, 76, 79, 82, 85, 88, 91, 94, 97, 100, 103, 106, 109, 112, 115, 118, 121, 124, 127, 130, 133, 136, 139, 142, 145, 148, 151, 154, 157, 160, 163, 166, 169, 172, 175, 178, 181, 184, 187, 190, 193, 196]
OLD = [255, 254, 253, 252, 251, 250, 249, 248, 247, 246, 245, 244, 243, 242, 241, 240, 239, 238, 237, 236, 235, 234, 233, 232, 231, 230, 229, 228, 227, 226, 225, 224, 223, 222, 221, 220, 219, 218, 217, 216, 215, 214, 213, 212, 211, 210, 209, 208, 207, 206, 205, 204, 203, 202, 201, 200, 199, 198, 197, 196, 195, 194, 193, 192]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(64):
        if mask >> lane & 1: out.append(s2[s1[lane] & 63])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedEvex512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 66, 141, 202], 1, ('x', 18), 274, 6), ([98, 178, 117, 194, 141, 202], 1, ('x', 18), 282, 6), ([98, 178, 5, 71, 141, 192], 0, ('x', 16), 503, 6), ([98, 18, 125, 193, 141, 255], 15, ('x', 31), 265, 6), ([98, 50, 53, 69, 141, 204], 9, ('x', 20), 405, 6), ([98, 146, 93, 195, 141, 221], 3, ('x', 29), 331, 6), ([98, 50, 61, 70, 141, 225], 12, ('x', 17), 390, 6), ([98, 178, 13, 196, 141, 245], 6, ('x', 21), 492, 6), ([98, 50, 29, 66, 141, 195], 8, ('x', 19), 450, 6), ([98, 178, 101, 199, 141, 214], 2, ('x', 22), 319, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermb", ("x", a), b, 64, cc, size))
                base = [98, 178, 117, 66, 141, 202]
                bad = []
                for idx, val in [(1, 242), (1, 162), (1, 176), (1, 177), (1, 179), (1, 186), (1, 182), (2, 245), (2, 116), (2, 118), (2, 119), (2, 113), (3, 2), (3, 34), (3, 98), (3, 82), (3, 74), (3, 64), (4, 140), (4, 142), (4, 0), (4, 255), (5, 74), (5, 10), (5, 138)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 18446744073709551615, 12297829382473034410, 6148914691236517205, 9223372036854775809, 17361641481138401520, 36893488147419103231, 4722366482869645213695]:
                    m = machine(mod, k={2: mask}, zmm={1: pack(OLD) | (0xFF << 512), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, [98, 178, 117, 66, 141, 202]))
                    self.assertEqual(m.zmm[1], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[1], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={1: pack(OLD) | (0xFF << 512), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, [98, 178, 117, 194, 141, 202]))
                    self.assertEqual(m.zmm[1], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xf0f0f0f0f0f0f0f0}, zmm={0: pack(OLD), 31: pack(S1), 16: pack(S2)})
                m.step(dec(mod, [98, 178, 5, 71, 141, 192]))
                self.assertEqual(m.zmm[0], model(S1, S2, OLD, 0xf0f0f0f0f0f0f0f0, 0))
                m = machine(mod, k={1: 0xcccccccccccccccc}, zmm={15: pack(OLD), 16: pack(S2), 31: pack(S1)})
                m.step(dec(mod, [98, 18, 125, 193, 141, 255]))
                self.assertEqual(m.zmm[15], model(S2, S1, OLD, 0xcccccccccccccccc, 1))
                m = machine(mod, k={5: 0xf0f0f0f0f0f0f0f0}, zmm={9: pack(OLD), 25: pack(S1), 20: pack(S2)})
                m.step(dec(mod, [98, 50, 53, 69, 141, 204]))
                self.assertEqual(m.zmm[9], model(S1, S2, OLD, 0xf0f0f0f0f0f0f0f0, 0))
if __name__ == "__main__": unittest.main()
