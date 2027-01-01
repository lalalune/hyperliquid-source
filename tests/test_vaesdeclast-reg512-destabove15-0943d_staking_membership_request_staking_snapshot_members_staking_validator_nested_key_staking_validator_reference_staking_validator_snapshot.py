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
def machine(mod, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    return m
SBOX = [99, 124, 119, 123, 242, 107, 111, 197, 48, 1, 103, 43, 254, 215, 171, 118, 202, 130, 201, 125, 250, 89, 71, 240, 173, 212, 162, 175, 156, 164, 114, 192, 183, 253, 147, 38, 54, 63, 247, 204, 52, 165, 229, 241, 113, 216, 49, 21, 4, 199, 35, 195, 24, 150, 5, 154, 7, 18, 128, 226, 235, 39, 178, 117, 9, 131, 44, 26, 27, 110, 90, 160, 82, 59, 214, 179, 41, 227, 47, 132, 83, 209, 0, 237, 32, 252, 177, 91, 106, 203, 190, 57, 74, 76, 88, 207, 208, 239, 170, 251, 67, 77, 51, 133, 69, 249, 2, 127, 80, 60, 159, 168, 81, 163, 64, 143, 146, 157, 56, 245, 188, 182, 218, 33, 16, 255, 243, 210, 205, 12, 19, 236, 95, 151, 68, 23, 196, 167, 126, 61, 100, 93, 25, 115, 96, 129, 79, 220, 34, 42, 144, 136, 70, 238, 184, 20, 222, 94, 11, 219, 224, 50, 58, 10, 73, 6, 36, 92, 194, 211, 172, 98, 145, 149, 228, 121, 231, 200, 55, 109, 141, 213, 78, 169, 108, 86, 244, 234, 101, 122, 174, 8, 186, 120, 37, 46, 28, 166, 180, 198, 232, 221, 116, 31, 75, 189, 139, 138, 112, 62, 181, 102, 72, 3, 246, 14, 97, 53, 87, 185, 134, 193, 29, 158, 225, 248, 152, 17, 105, 217, 142, 148, 155, 30, 135, 233, 206, 85, 40, 223, 140, 161, 137, 13, 191, 230, 66, 104, 65, 153, 45, 15, 176, 84, 187, 22]
INV = [0] * 256
for _i, _v in enumerate(SBOX): INV[_v] = _i
S1 = 0x2601dcb7926d4823fed9b48f6a4520fbd6b18c67421df8d3ae89643f1af5d0ab86613c17f2cda8835e3914efcaa5805b3611ecc7a27d58330ee9c49f7a55300b
S2 = 0x6c11b65b00a54aef9439de8328cd7217bc6106ab50f59a3fe4892ed3781dc2670cb156fba045ea8f34d97e23c86d12b75c01a64bf0953adf8429ce7318bd6207
OLD = 0xed9a46f3a05d09b6631fcc7925d28f3be89541feab5804b16e1ac77420dd8a36e3904cf9a6530fbc6915c27f2bd88531ee9b47f4a15e0ab76410cd7a26d3803
def model(s1, s2):
    res = 0
    for lane in range(4):
        a = [(s1 >> (128 * lane + 8 * i)) & 255 for i in range(16)]
        for r in range(4):
            for c in range(4):
                v = INV[a[r + 4 * ((c - r) % 4)]] ^ ((s2 >> (128 * lane + 8 * (r + 4 * c))) & 255)
                res |= v << (128 * lane + 8 * (r + 4 * c))
    return res
def enclast0(x):
    res = 0
    for lane in range(4):
        a = [(x >> (128 * lane + 8 * i)) & 255 for i in range(16)]
        for r in range(4):
            for c in range(4):
                res |= SBOX[a[r + 4 * ((c + r) % 4)]] << (128 * lane + 8 * (r + 4 * c))
    return res
class Reg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 85, 72, 223, 204], 17, ('x', 4), 80, 6), ([98, 226, 93, 64, 223, 204], 17, ('x', 4), 320, 6), ([98, 34, 93, 64, 223, 252], 31, ('x', 20), 320, 6), ([98, 226, 125, 72, 223, 192], 16, ('x', 0), 0, 6), ([98, 130, 85, 72, 223, 207], 17, ('x', 31), 80, 6), ([98, 34, 125, 64, 223, 192], 24, ('x', 16), 256, 6), ([98, 66, 53, 72, 223, 201], 25, ('x', 9), 144, 6), ([98, 162, 117, 64, 223, 225], 20, ('x', 17), 272, 6), ([98, 162, 117, 64, 223, 201], 17, ('x', 17), 272, 6), ([98, 2, 29, 64, 223, 244], 30, ('x', 28), 448, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vaesdeclast", ("x", a), b, 64, cc, size))
                base = [98, 226, 85, 72, 223, 204]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 242), (1, 234), (1, 230), (2, 213), (2, 81), (2, 84), (2, 86), (2, 87), (3, 200), (3, 8), (3, 40), (3, 104), (3, 88), (3, 73), (3, 74), (3, 79), (4, 222), (4, 220), (4, 221), (4, 0), (4, 255), (5, 12), (5, 76), (5, 140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, zmm={17: OLD | (0xFF << 512), 5: S1, 4: S2})
                m.step(dec(mod, [98, 226, 85, 72, 223, 204]))
                self.assertEqual(m.zmm[17], model(S1, S2))
                self.assertEqual(m.xmm[17], model(S1, S2) & ((1 << 128) - 1))
                # src1 above 15 via V' clear
                m = machine(mod, zmm={17: OLD, 20: S1, 4: S2})
                m.step(dec(mod, [98, 226, 93, 64, 223, 204]))
                self.assertEqual(m.zmm[17], model(S1, S2))
                # aliasing dest = src1 = src2
                m = machine(mod, zmm={17: S1})
                m.step(dec(mod, [98, 162, 117, 64, 223, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1))
                # dest 31, src1/src2 20
                m = machine(mod, zmm={31: OLD, 20: S2})
                m.step(dec(mod, [98, 34, 93, 64, 223, 252]))
                self.assertEqual(m.zmm[31], model(S2, S2))
                # zero round key: inverse of vaesenclast with zero key
                m = machine(mod, zmm={17: OLD, 5: enclast0(S1), 4: 0})
                m.step(dec(mod, [98, 226, 85, 72, 223, 204]))
                self.assertEqual(m.zmm[17], S1)
                # zero state, zero key: InvSubBytes(0) = 0x52 in every byte
                m = machine(mod, zmm={17: OLD, 5: 0, 4: 0})
                m.step(dec(mod, [98, 226, 85, 72, 223, 204]))
                self.assertEqual(m.zmm[17], int.from_bytes(bytes([0x52]) * 64, "little"))
if __name__ == "__main__": unittest.main()
