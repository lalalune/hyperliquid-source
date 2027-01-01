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
BITS = 8; LANES = 64; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [0, 1, 4, 7, 8, 15, 16, 31, 32, 55, 56, 57, 60, 63, 64, 127, 211, 240, 13, 42, 71, 100, 129, 158, 187, 216, 245, 18, 47, 76, 105, 134, 163, 192, 221, 250, 23, 52, 81, 110, 139, 168, 197, 226, 255, 28, 57, 86, 115, 144, 173, 202, 231, 4, 33, 62, 91, 120, 149, 178, 207, 236, 9, 38]
S2 = [19, 92, 165, 238, 55, 128, 201, 18, 91, 164, 237, 54, 127, 200, 17, 90, 163, 236, 53, 126, 199, 16, 89, 162, 235, 52, 125, 198, 15, 88, 161, 234, 51, 124, 197, 14, 87, 160, 233, 50, 123, 196, 13, 86, 159, 232, 49, 122, 195, 12, 85, 158, 231, 48, 121, 194, 11, 84, 157, 230, 47, 120, 193, 10]
OLD = [7, 48, 89, 130, 171, 212, 253, 38, 79, 120, 161, 202, 243, 28, 69, 110, 151, 192, 233, 18, 59, 100, 141, 182, 223, 8, 49, 90, 131, 172, 213, 254, 39, 80, 121, 162, 203, 244, 29, 70, 111, 152, 193, 234, 19, 60, 101, 142, 183, 224, 9, 50, 91, 132, 173, 214, 255, 40, 81, 122, 163, 204, 245, 30]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            ctrl = s1[lane] & 63
            dq = sum(s2[(lane // 8) * 8 + j] << (8 * j) for j in range(8))
            out.append(((dq >> ctrl) | (dq << ((64 - ctrl) & 63))) & 0xFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 226, 213, 74, 131, 204], 17, ('x', 4), 82, 6), ([98, 226, 213, 202, 131, 204], 17, ('x', 4), 90, 6), ([98, 34, 253, 199, 131, 252], 31, ('x', 20), 271, 6), ([98, 226, 253, 73, 131, 192], 16, ('x', 0), 1, 6), ([98, 130, 213, 74, 131, 207], 17, ('x', 31), 82, 6), ([98, 34, 253, 67, 131, 192], 24, ('x', 16), 259, 6), ([98, 66, 181, 205, 131, 201], 25, ('x', 9), 157, 6), ([98, 162, 245, 70, 131, 225], 20, ('x', 17), 278, 6), ([98, 162, 245, 66, 131, 201], 17, ('x', 17), 274, 6), ([98, 2, 157, 76, 131, 244], 30, ('x', 28), 196, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmultishiftqb", ("x", a), b, 64, cc, size))
                base = [98, 226, 213, 74, 131, 204]
                bad = []
                for idx, val in [(1, 242), (1, 224), (1, 225), (1, 227), (1, 234), (1, 230), (2, 85), (2, 212), (2, 214), (2, 215), (2, 209), (3, 10), (3, 42), (3, 106), (3, 90), (3, 72), (4, 130), (4, 132), (4, 0), (4, 255), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 18446744073709551615, 12297829382473034410, 6148914691236517205, 9223372036854775809, 17361641481138401520, 36893488147419103231, 4722366482869645213695]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 213, 74, 131, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 213, 202, 131, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xbbbbbbbbbbbbbbbb}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 245, 66, 131, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xbbbbbbbbbbbbbbbb, 0))
                m = machine(mod, k={5: 0xcccccccccccccccc}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 66, 181, 205, 131, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xcccccccccccccccc, 1))
                m = machine(mod, k={7: 0xf0f0f0f0f0f0f0f0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S2)})
                m.step(dec(mod, [98, 34, 253, 199, 131, 252]))
                self.assertEqual(m.zmm[31], model(S1, S2, OLD, 0xf0f0f0f0f0f0f0f0, 1))
if __name__ == "__main__": unittest.main()
