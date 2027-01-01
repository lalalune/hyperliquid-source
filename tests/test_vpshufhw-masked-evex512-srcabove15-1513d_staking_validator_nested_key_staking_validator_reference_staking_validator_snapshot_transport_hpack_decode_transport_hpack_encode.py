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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
OLD = [4096, 4369, 4642, 4915, 5188, 5461, 5734, 6007, 6280, 6553, 6826, 7099, 7372, 7645, 7918, 8191, 8464, 8737, 9010, 9283, 9556, 9829, 10102, 10375, 10648, 10921, 11194, 11467, 11740, 12013, 12286, 12559]
S = [40960, 41217, 41474, 41731, 41988, 42245, 42502, 42759, 43016, 43273, 43530, 43787, 44044, 44301, 44558, 44815, 45072, 45329, 45586, 45843, 46100, 46357, 46614, 46871, 47128, 47385, 47642, 47899, 48156, 48413, 48670, 48927]
def model(old, s, mask, z, imm):
    out = []
    for lane in range(4):
        for j in range(8):
            w = lane * 8 + j
            sh = s[w] if j < 4 else s[lane * 8 + 4 + (imm >> (2 * (j - 4)) & 3)]
            out.append(sh if mask >> w & 1 else (0 if z else old[w]))
    return pack(out)
class MaskedReg512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 126, 74, 112, 209, 27], 2, ('x', 17), 434, 7), ([98, 177, 126, 202, 112, 209, 27], 2, ('x', 17), 442, 7), ([98, 17, 126, 207, 112, 255, 228], 15, ('x', 31), 3663, 7), ([98, 177, 126, 73, 112, 192, 0], 0, ('x', 16), 1, 7), ([98, 49, 126, 75, 112, 204, 255], 9, ('x', 20), 4083, 7), ([98, 17, 126, 205, 112, 197, 78], 8, ('x', 29), 1261, 7), ([98, 177, 126, 78, 112, 251, 147], 7, ('x', 19), 2358, 7), ([98, 177, 126, 76, 112, 221, 108], 3, ('x', 21), 1732, 7), ([98, 49, 126, 74, 112, 230, 216], 12, ('x', 22), 3458, 7), ([98, 177, 126, 73, 112, 201, 27], 1, ('x', 17), 433, 7), ([98, 177, 126, 73, 112, 232, 27], 5, ('x', 16), 433, 7), ([98, 17, 126, 79, 112, 215, 27], 10, ('x', 31), 439, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpshufhw", ("x", a), b, 16, cc, size))
                base = [98, 177, 126, 74, 112, 209, 27]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (2, 254), (2, 122), (2, 6), (2, 124), (2, 125), (2, 127), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 111), (4, 113), (4, 114), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 65535, 1103806595071, 252645135]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(S)})
                    m.step(dec(mod, [98, 177, 126, 74, 112, 209, 27]))
                    self.assertEqual(m.zmm[2], model(OLD, S, mask, 0, 0x1B), hex(mask))
                    self.assertEqual(m.xmm[2], model(OLD, S, mask, 0, 0x1B) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(S)})
                    m.step(dec(mod, [98, 177, 126, 202, 112, 209, 27]))
                    self.assertEqual(m.zmm[2], model(OLD, S, mask, 1, 0x1B), hex(mask))
                m = machine(mod, k={7: 0xAAAAAAAA}, zmm={15: pack(OLD), 31: pack(S)})
                m.step(dec(mod, [98, 17, 126, 207, 112, 255, 228]))
                self.assertEqual(m.zmm[15], model(OLD, S, 0xAAAAAAAA, 1, 0xE4))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack(OLD), 16: pack(S)})
                m.step(dec(mod, [98, 177, 126, 73, 112, 192, 0]))
                self.assertEqual(m.zmm[0], model(OLD, S, 0x55555555, 0, 0x00))
                m = machine(mod, k={3: 0x80000001}, zmm={9: pack(OLD), 20: pack(S)})
                m.step(dec(mod, [98, 49, 126, 75, 112, 204, 255]))
                self.assertEqual(m.zmm[9], model(OLD, S, 0x80000001, 0, 0xFF))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(S)})
            m.step(dec(mod, [98, 177, 126, 74, 112, 209, 27]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0xFFFFFFFF}, zmm={2: pack(OLD), 17: pack(S)})
            m.step(dec(mod, [98, 177, 126, 74, 112, 209, 27]))
            self.assertEqual(m.zmm[2], model(OLD, S, 0xFFFFFFFF, 0, 0x1B))
            # low words copied, high words reversed within lane by 0x1B
            self.assertEqual([m.zmm[2] >> (16 * i) & 0xFFFF for i in range(8)],
                             [S[0], S[1], S[2], S[3], S[7], S[6], S[5], S[4]])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(S)})
            m.step(dec(mod, [98, 177, 126, 202, 112, 209, 27]))
            self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
