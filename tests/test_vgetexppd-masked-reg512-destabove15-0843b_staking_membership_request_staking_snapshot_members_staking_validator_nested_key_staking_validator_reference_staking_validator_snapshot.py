import struct, sys, unittest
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
BITS = 64; LANES = 8; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [0, 9223372036854775808, 9218868437227405312, 18442240474082181120, 9221120237041090561, 1, 2251799813685248, 4607182418800017408]
S2 = [4611686018427387904, 4602678819172646912, 13844065254536904704, 4613937818241073152, 4652218415073722368, 13821547256400052224, 4503599627370496, 9097811302482466869]
OLD = [4636772475726725120, 4636842844470902784, 4636913213215080448, 4636983581959258112, 4637053950703435776, 4637124319447613440, 4637194688191791104, 4637265056935968768]
def _exp_bits(b):
    import math as _m
    x = struct.unpack('<d', b.to_bytes(8, 'little'))[0]
    if _m.isnan(x) or _m.isinf(x): v = _m.inf
    elif x == 0.0: v = -_m.inf
    else: v = float(_m.frexp(x)[1] - 1)
    return int.from_bytes(struct.pack('<d', v), 'little')
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append(_exp_bits(s2[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 226, 253, 74, 66, 204], 17, ('x', 4), 2, 6), ([98, 226, 253, 202, 66, 204], 17, ('x', 4), 10, 6), ([98, 34, 253, 207, 66, 252], 31, ('x', 20), 15, 6), ([98, 226, 253, 73, 66, 192], 16, ('x', 0), 1, 6), ([98, 130, 253, 74, 66, 207], 17, ('x', 31), 2, 6), ([98, 34, 253, 75, 66, 192], 24, ('x', 16), 3, 6), ([98, 66, 253, 205, 66, 201], 25, ('x', 9), 13, 6), ([98, 162, 253, 78, 66, 225], 20, ('x', 17), 6, 6), ([98, 162, 253, 74, 66, 201], 17, ('x', 17), 2, 6), ([98, 2, 253, 76, 66, 244], 30, ('x', 28), 4, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vgetexppd", ("x", a), b, 64, cc, size))
                base = [98, 226, 253, 74, 66, 204]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 242), (2, 125), (2, 249), (2, 252), (2, 254), (2, 255), (2, 245), (2, 189), (2, 133), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 67), (4, 65), (4, 68), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 65535]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 253, 74, 66, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 253, 202, 66, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 253, 74, 66, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0, 0))
                m = machine(mod, k={5: 0xc0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 66, 253, 205, 66, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0, 1))
                m = machine(mod, k={7: 0xf0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 34, 253, 207, 66, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0, 1))
if __name__ == "__main__": unittest.main()
