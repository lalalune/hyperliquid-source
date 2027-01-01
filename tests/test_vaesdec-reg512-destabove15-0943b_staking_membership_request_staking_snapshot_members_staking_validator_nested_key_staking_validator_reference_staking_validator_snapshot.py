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
def pack(bs):
    out = 0
    for i, v in enumerate(bs): out |= v << (8 * i)
    return out
S1 = [11, 48, 85, 122, 159, 196, 233, 14, 51, 88, 125, 162, 199, 236, 17, 54, 91, 128, 165, 202, 239, 20, 57, 94, 131, 168, 205, 242, 23, 60, 97, 134, 171, 208, 245, 26, 63, 100, 137, 174, 211, 248, 29, 66, 103, 140, 177, 214, 251, 32, 69, 106, 143, 180, 217, 254, 35, 72, 109, 146, 183, 220, 1, 38]
S2 = [7, 98, 189, 24, 115, 206, 41, 132, 223, 58, 149, 240, 75, 166, 1, 92, 183, 18, 109, 200, 35, 126, 217, 52, 143, 234, 69, 160, 251, 86, 177, 12, 103, 194, 29, 120, 211, 46, 137, 228, 63, 154, 245, 80, 171, 6, 97, 188, 23, 114, 205, 40, 131, 222, 57, 148, 239, 74, 165, 0, 91, 182, 17, 108]
OLD = [165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165, 165]
# Independent model: S-box generated from GF(2^8) inverse + affine
# transform, inverted; no table shared with the implementation.
def _gmul(a, b):
    r = 0
    for _ in range(8):
        if b & 1: r ^= a
        a = ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF
        b >>= 1
    return r
def _ginv(a):
    if a == 0: return 0
    r = 1
    for _ in range(254): r = _gmul(r, a)
    return r
def _sbox(a):
    x = _ginv(a); s = x
    for i in range(1, 5): s ^= ((x << i) | (x >> (8 - i))) & 0xFF
    return (s ^ 0x63) & 0xFF
INV = [0] * 256
for _i in range(256): INV[_sbox(_i)] = _i
def aesdec_lane(st, key):
    st = [INV[st[4 * ((c - r) % 4) + r]] for c in range(4) for r in range(4)]
    out = [0] * 16
    for c in range(4):
        a = st[4 * c:4 * c + 4]
        out[4 * c + 0] = _gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9)
        out[4 * c + 1] = _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13)
        out[4 * c + 2] = _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11)
        out[4 * c + 3] = _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14)
    return [out[i] ^ key[i] for i in range(16)]
def model(s1, s2):
    out = []
    for lane in range(4):
        out += aesdec_lane(s1[16 * lane:16 * lane + 16], s2[16 * lane:16 * lane + 16])
    return pack(out)
class VaesdecReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 85, 72, 222, 204], 17, ('x', 4), 80, 6), ([98, 2, 93, 64, 222, 255], 31, ('x', 31), 320, 6), ([98, 226, 125, 72, 222, 192], 16, ('x', 0), 0, 6), ([98, 130, 85, 64, 222, 207], 17, ('x', 31), 336, 6), ([98, 34, 125, 64, 222, 192], 24, ('x', 16), 256, 6), ([98, 66, 53, 72, 222, 201], 25, ('x', 9), 144, 6), ([98, 162, 117, 64, 222, 225], 20, ('x', 17), 272, 6), ([98, 162, 117, 64, 222, 201], 17, ('x', 17), 272, 6), ([98, 2, 29, 64, 222, 244], 30, ('x', 28), 448, 6), ([98, 2, 5, 64, 222, 255], 31, ('x', 31), 496, 6), ([98, 226, 213, 72, 222, 204], 17, ('x', 4), 80, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vaesdec", ("x", a), b, 64, cc, size))
                base = [98, 226, 85, 72, 222, 204]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 242), (1, 230), (1, 234), (2, 84), (2, 86), (2, 87), (2, 81), (3, 200), (3, 88), (3, 8), (3, 40), (3, 104), (3, 73), (3, 74), (3, 79), (4, 223), (4, 220), (4, 221), (4, 0), (4, 255), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                m.step(dec(mod, [98, 226, 85, 72, 222, 204]))
                self.assertEqual(m.zmm[17], model(S1, S2))
                self.assertEqual(m.xmm[17], model(S1, S2) & ((1 << 128) - 1))
                m = machine(mod, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 117, 64, 222, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1))
                m = machine(mod, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 66, 53, 72, 222, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2))
                m = machine(mod, zmm={31: pack(OLD), 20: pack(S1)})
                m.step(dec(mod, [98, 2, 93, 64, 222, 255]))
                self.assertEqual(m.zmm[31], model(S1, OLD))
    def test_anchors(self):
        # Known inverse S-box values and the all-zero state/key lane:
        # InvSubBytes(0)=0x52, InvMixColumns of a constant column is
        # the same constant (14^11^13^9 = 1), so result is all 0x52.
        self.assertEqual((INV[0x00], INV[0x63], INV[0x7C], INV[0xED]), (0x52, 0x00, 0x01, 0x53))
        for mod in MODULES:
            m = machine(mod, zmm={17: pack(OLD), 5: 0, 4: 0})
            m.step(dec(mod, [98, 226, 85, 72, 222, 204]))
            self.assertEqual(m.zmm[17], int.from_bytes(bytes([0x52] * 64), "little"))
            # State byte 0x63 in every position, key zero: inverse
            # S-box gives 0, so the whole result is zero.
            m = machine(mod, zmm={17: pack(OLD), 5: int.from_bytes(bytes([0x63] * 64), "little"), 4: 0})
            m.step(dec(mod, [98, 226, 85, 72, 222, 204]))
            self.assertEqual(m.zmm[17], 0)
if __name__ == "__main__": unittest.main()
