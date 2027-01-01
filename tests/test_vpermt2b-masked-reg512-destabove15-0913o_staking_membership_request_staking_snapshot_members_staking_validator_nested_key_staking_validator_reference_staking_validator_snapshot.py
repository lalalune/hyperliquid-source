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
A = [1, 4, 7, 10, 13, 16, 19, 22, 25, 28, 31, 34, 37, 40, 43, 46, 49, 52, 55, 58, 61, 64, 67, 70, 73, 76, 79, 82, 85, 88, 91, 94, 97, 100, 103, 106, 109, 112, 115, 118, 121, 124, 127, 130, 133, 136, 139, 142, 145, 148, 151, 154, 157, 160, 163, 166, 169, 172, 175, 178, 181, 184, 187, 190]
B = [128, 133, 138, 143, 148, 153, 158, 163, 168, 173, 178, 183, 188, 193, 198, 203, 208, 213, 218, 223, 228, 233, 238, 243, 248, 253, 2, 7, 12, 17, 22, 27, 32, 37, 42, 47, 52, 57, 62, 67, 72, 77, 82, 87, 92, 97, 102, 107, 112, 117, 122, 127, 132, 137, 142, 147, 152, 157, 162, 167, 172, 177, 182, 187]
IDX = [255, 62, 61, 124, 187, 58, 121, 56, 183, 118, 53, 52, 243, 50, 49, 112, 175, 46, 109, 44, 171, 106, 41, 40, 231, 38, 37, 100, 163, 34, 97, 32, 159, 94, 29, 28, 219, 26, 25, 88, 151, 22, 85, 20, 147, 82, 17, 16, 207, 14, 13, 76, 139, 10, 73, 8, 135, 70, 5, 4, 195, 2, 1, 64]
def model(table_a, index, table_b, mask, z):
    out = []
    for lane in range(64):
        idx = index[lane]
        cand = (table_b if idx & 0x40 else table_a)[idx & 0x3F]
        if mask >> lane & 1: out.append(cand)
        elif z: out.append(0)
        else: out.append(table_a[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 85, 74, 125, 204], 17, ('x', 4), 82, 6), ([98, 226, 85, 202, 125, 204], 17, ('x', 4), 90, 6), ([98, 34, 93, 199, 125, 252], 31, ('x', 20), 335, 6), ([98, 226, 125, 73, 125, 192], 16, ('x', 0), 1, 6), ([98, 130, 85, 74, 125, 207], 17, ('x', 31), 82, 6), ([98, 34, 125, 67, 125, 192], 24, ('x', 16), 259, 6), ([98, 66, 53, 205, 125, 201], 25, ('x', 9), 157, 6), ([98, 162, 117, 198, 125, 225], 20, ('x', 17), 286, 6), ([98, 162, 117, 66, 125, 201], 17, ('x', 17), 274, 6), ([98, 2, 29, 68, 125, 244], 30, ('x', 28), 452, 6), ([98, 226, 117, 66, 125, 204], 17, ('x', 4), 274, 6), ([98, 162, 85, 74, 125, 201], 17, ('x', 17), 82, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2b", ("x", a), b, 64, cc, size))
                base = [98, 226, 85, 74, 125, 204]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 242), (1, 230), (1, 234), (2, 213), (2, 81), (2, 84), (2, 86), (2, 87), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (4, 124), (4, 126), (4, 117), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 18446744073709551615, 12297829382473034410, 6148914691236517205, 9223372036854775809, 4340410370284600380, 36893488147419103231]:
                    for raw, z in (([98, 226, 85, 74, 125, 204], 0), ([98, 226, 85, 202, 125, 204], 1)):
                        m = machine(mod, k={2: mask}, zmm={17: pack(A) | (0xFF << 512), 5: pack(IDX), 4: pack(B)})
                        m.step(dec(mod, raw))
                        exp = model(A, IDX, B, mask, z)
                        self.assertEqual(m.zmm[17], exp, (hex(mask), z))
                        self.assertEqual(m.xmm[17], exp & ((1 << 128) - 1))
                # alias dest=index=17, table B=4 (table A is dest)
                m = machine(mod, k={2: 0xB0B0B0B0B0B0B0B0}, zmm={17: pack(IDX), 4: pack(B)})
                m.step(dec(mod, [98, 226, 117, 66, 125, 204]))
                self.assertEqual(m.zmm[17], model(IDX, IDX, B, 0xB0B0B0B0B0B0B0B0, 0))
                # alias dest=table B=17, index=5
                m = machine(mod, k={2: 0x0FF00FF00FF00FF0}, zmm={17: pack(A), 5: pack(IDX)})
                m.step(dec(mod, [98, 162, 85, 74, 125, 201]))
                self.assertEqual(m.zmm[17], model(A, IDX, A, 0x0FF00FF00FF00FF0, 0))
                # alias dest=index=table B=17
                m = machine(mod, k={2: 0xF00FF00FF00FF00F}, zmm={17: pack(IDX)})
                m.step(dec(mod, [98, 162, 117, 66, 125, 201]))
                self.assertEqual(m.zmm[17], model(IDX, IDX, IDX, 0xF00FF00FF00FF00F, 0))
                # dest25 index=table B=9, k5, zeroing
                m = machine(mod, k={5: 0xC0C0C0C0C0C0C0C0}, zmm={25: pack(A), 9: pack(IDX)})
                m.step(dec(mod, [98, 66, 53, 205, 125, 201]))
                self.assertEqual(m.zmm[25], model(A, IDX, IDX, 0xC0C0C0C0C0C0C0C0, 1))
                # dest31 index=table B=20, k7, zeroing
                m = machine(mod, k={7: 0xF0F0F0F0F0F0F0F0}, zmm={31: pack(A), 20: pack(IDX)})
                m.step(dec(mod, [98, 34, 93, 199, 125, 252]))
                self.assertEqual(m.zmm[31], model(A, IDX, IDX, 0xF0F0F0F0F0F0F0F0, 1))
                # dest16 index=table B=0, k1, merging
                m = machine(mod, k={1: 0x00000000FFFFFFFF}, zmm={16: pack(A), 0: pack(IDX)})
                m.step(dec(mod, [98, 226, 125, 73, 125, 192]))
                self.assertEqual(m.zmm[16], model(A, IDX, IDX, 0x00000000FFFFFFFF, 0))
    def test_anchors(self):
        # index 0x00 -> A[0], 0x3F -> A[63], 0x40 -> B[0], 0x7F -> B[63],
        # 0x80 -> A[0] (bit7 ignored), 0xFF -> B[63]
        idx = [0x00, 0x3F, 0x40, 0x7F, 0x80, 0xFF] + [0x00] * 58
        for mod in MODULES:
            m = machine(mod, k={2: 0x3F}, zmm={17: pack(A), 5: pack(idx), 4: pack(B)})
            m.step(dec(mod, [98, 226, 85, 74, 125, 204]))
            got = [(m.zmm[17] >> (8 * i)) & 0xFF for i in range(6)]
            self.assertEqual(got, [A[0], A[63], B[0], B[63], A[0], B[63]])
if __name__ == "__main__": unittest.main()
