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
BITS = 8; LANES = 64; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [21, 89, 0, 16, 45, 192, 233, 157, 61, 49, 56, 232, 5, 152, 49, 181, 69, 9, 208, 192, 93, 112, 25, 205, 109, 225, 136, 152, 181, 72, 97, 229, 181, 185, 160, 112, 141, 32, 73, 61, 221, 145, 88, 72, 229, 248, 145, 85, 229, 105, 112, 32, 61, 208, 249, 109, 13, 65, 40, 248, 21, 168, 193, 133]
S2 = [0, 1, 7, 8, 56, 63, 64, 255, 9, 16, 31, 32, 57, 62, 127, 128, 3, 11, 24, 40, 48, 55, 65, 192, 5, 13, 21, 29, 37, 45, 53, 61, 2, 10, 18, 26, 34, 42, 50, 58, 6, 14, 22, 30, 38, 46, 54, 59, 4, 12, 20, 28, 36, 44, 52, 60, 15, 23, 39, 47, 51, 63, 66, 254]
OLD = [165, 180, 135, 150, 225, 240, 195, 210, 45, 60, 15, 30, 105, 120, 75, 90, 181, 132, 151, 230, 241, 192, 211, 34, 61, 12, 31, 110, 121, 72, 91, 170, 133, 148, 231, 246, 193, 208, 35, 50, 13, 28, 111, 126, 73, 88, 171, 186, 149, 228, 247, 198, 209, 32, 51, 2, 29, 108, 127, 78, 89, 168, 187, 138]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            qword = sum(s1[(lane // 8) * 8 + k] << (8 * k) for k in range(8))
            out.append((qword >> (s2[lane] & 63)) & 0xFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 226, 213, 74, 131, 204], 17, ('x', 4), 82, 6), ([98, 226, 213, 202, 131, 204], 17, ('x', 4), 90, 6), ([98, 34, 253, 199, 131, 252], 31, ('x', 20), 271, 6), ([98, 226, 245, 65, 131, 192], 16, ('x', 0), 273, 6), ([98, 130, 213, 74, 131, 207], 17, ('x', 31), 82, 6), ([98, 34, 253, 67, 131, 192], 24, ('x', 16), 259, 6), ([98, 66, 181, 205, 131, 201], 25, ('x', 9), 157, 6), ([98, 162, 245, 70, 131, 225], 20, ('x', 17), 278, 6), ([98, 162, 245, 66, 131, 201], 17, ('x', 17), 274, 6), ([98, 2, 229, 76, 131, 244], 30, ('x', 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmultishiftqb", ("x", a), b, 64, cc, size))
                base = [98, 226, 213, 74, 131, 204]
                bad = []
                for idx, val in [(1, 242), (1, 224), (1, 225), (1, 227), (1, 234), (1, 230), (2, 85), (2, 212), (2, 214), (2, 215), (2, 209), (3, 10), (3, 42), (3, 106), (3, 90), (3, 72), (4, 219), (4, 130), (4, 132), (4, 255), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 18446744073709551615, 12297829382473034410, 6148914691236517205, 9223372036854775809, 4340410370284600380, 36893488147419103231, 4722366482869645213695]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 213, 74, 131, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 213, 202, 131, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0b0b0b0b0b0b0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 245, 66, 131, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0b0b0b0b0b0b0b0, 0))
                m = machine(mod, k={5: 0xc0c0c0c0c0c0c0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 66, 181, 205, 131, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0c0c0c0c0c0c0c0, 1))
                m = machine(mod, k={7: 0xf0f0f0f0f0f0f0f0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 34, 253, 199, 131, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0f0f0f0f0f0f0f0, 1))
if __name__ == "__main__": unittest.main()
