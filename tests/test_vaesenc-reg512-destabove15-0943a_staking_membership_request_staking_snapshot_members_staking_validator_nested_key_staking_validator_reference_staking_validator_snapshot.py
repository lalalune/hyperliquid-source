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
# Independent model: S-box via log/exp tables (generator 3), xtime MixColumns.
_EXP = [1] * 512; _LOG = [0] * 256
for _i in range(1, 255):
    _x = _EXP[_i - 1]; _EXP[_i] = _x ^ ((_x << 1) & 0xFF) ^ (0x1B if _x & 0x80 else 0) ^ _x
    # multiply by 3 = xtime(x) ^ x, recomputed cleanly below
_x = 1
for _i in range(255):
    _EXP[_i] = _x; _LOG[_x] = _i
    _x2 = ((_x << 1) ^ 0x1B) & 0xFF if _x & 0x80 else _x << 1
    _x = _x2 ^ _x
for _i in range(255, 512): _EXP[_i] = _EXP[_i - 255]
def _mul(a, b):
    return 0 if not a or not b else _EXP[_LOG[a] + _LOG[b]]
def _sbox(x):
    inv = 0 if x == 0 else _EXP[255 - _LOG[x]]
    s = inv
    for i in range(1, 5): s ^= ((inv << i) | (inv >> (8 - i))) & 0xFF
    return s ^ 0x63
_S = [_sbox(i) for i in range(256)]
def model(src1, src2):
    result = 0
    for lane in range(4):
        st = [(src1 >> (128 * lane + 8 * i)) & 0xFF for i in range(16)]
        key = [(src2 >> (128 * lane + 8 * i)) & 0xFF for i in range(16)]
        sh = [_S[st[4 * (((i // 4) + (i % 4)) % 4) + (i % 4)]] for i in range(16)]
        out = [0] * 16
        for c in range(4):
            a = sh[4 * c:4 * c + 4]
            out[4 * c] = _mul(a[0], 2) ^ _mul(a[1], 3) ^ a[2] ^ a[3]
            out[4 * c + 1] = a[0] ^ _mul(a[1], 2) ^ _mul(a[2], 3) ^ a[3]
            out[4 * c + 2] = a[0] ^ a[1] ^ _mul(a[2], 2) ^ _mul(a[3], 3)
            out[4 * c + 3] = _mul(a[0], 3) ^ a[1] ^ a[2] ^ _mul(a[3], 2)
        for i in range(16): result |= (out[i] ^ key[i]) << (128 * lane + 8 * i)
    return result
S1 = 5937993891064773908807826896343555823671871941008043184792786353564696903781907323948409144485880438591979879795700483303464219063910931811222294637122563; S2 = 10562527781918331275193774342091509948216182178961043713652196627783626219715473956352901427046117388112886003260538312631265200285537202021061023036809733; OLD = 11354521480632818062010654895443311475646686466284621686476412460157773791151792515669209951368227542666331704773092713363913221399621304608129718880439552
class VaesencReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 85, 72, 220, 204], 17, ('x', 4), 80, 6), ([98, 2, 93, 64, 220, 252], 31, ('x', 28), 320, 6), ([98, 226, 125, 72, 220, 192], 16, ('x', 0), 0, 6), ([98, 130, 93, 64, 220, 207], 17, ('x', 31), 320, 6), ([98, 34, 125, 64, 220, 192], 24, ('x', 16), 256, 6), ([98, 66, 53, 72, 220, 201], 25, ('x', 9), 144, 6), ([98, 162, 117, 64, 220, 225], 20, ('x', 17), 272, 6), ([98, 162, 117, 64, 220, 201], 17, ('x', 17), 272, 6), ([98, 2, 29, 64, 220, 244], 30, ('x', 28), 448, 6), ([98, 162, 101, 72, 220, 222], 19, ('x', 22), 48, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vaesenc", ("x", a), b, 64, cc, size))
                base = [98, 226, 85, 72, 220, 204]; bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 242), (1, 230), (2, 213), (2, 81), (2, 84), (2, 86), (2, 87), (3, 8), (3, 40), (3, 104), (3, 200), (3, 88), (3, 73), (3, 74), (3, 79), (4, 219), (4, 221), (4, 0), (4, 255), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, zmm={17: OLD | (0xFF << 512), 5: S1, 4: S2})
                m.step(dec(mod, [98, 226, 85, 72, 220, 204]))
                self.assertEqual(m.zmm[17], model(S1, S2))
                self.assertEqual(m.xmm[17], model(S1, S2) & ((1 << 128) - 1))
                m = machine(mod, zmm={17: S1})
                m.step(dec(mod, [98, 162, 117, 64, 220, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1))
                m = machine(mod, zmm={25: OLD, 9: S2})
                m.step(dec(mod, [98, 66, 53, 72, 220, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2))
                m = machine(mod, zmm={31: OLD, 20: S1, 28: S2})
                m.step(dec(mod, [98, 2, 93, 64, 220, 252]))
                self.assertEqual(m.zmm[31], model(S1, S2))
    def test_fips197_anchor(self):
        # FIPS-197 state 00112233..ff, round key 000102..0f:
        # one AESENC round gives bytes 6378e4da f062fd71 a50f36ff dee684ac
        # (model verified by iterating to the FIPS-197 ciphertext
        # 69c4e0d86a7b0430d8cdb78070b4c55a). Lane byte i is state byte i.
        plain = int.from_bytes(bytes([0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff]), "little")
        key = int.from_bytes(bytes(range(16)), "little")
        want_lane = int.from_bytes(bytes.fromhex("6378e4daf062fd71a50f36ffdee684ac"), "little")
        self.assertEqual(model(plain, key) & ((1 << 128) - 1), want_lane)
        for mod in MODULES:
            m = machine(mod, zmm={17: OLD, 5: plain, 4: key})
            m.step(dec(mod, [98, 226, 85, 72, 220, 204]))
            self.assertEqual(m.zmm[17] & ((1 << 128) - 1), want_lane)
            # zero state/key lane anchor via model on all lanes
            m = machine(mod, zmm={17: OLD, 5: 0, 4: 0})
            m.step(dec(mod, [98, 226, 85, 72, 220, 204]))
            self.assertEqual(m.zmm[17], model(0, 0))
if __name__ == "__main__": unittest.main()
