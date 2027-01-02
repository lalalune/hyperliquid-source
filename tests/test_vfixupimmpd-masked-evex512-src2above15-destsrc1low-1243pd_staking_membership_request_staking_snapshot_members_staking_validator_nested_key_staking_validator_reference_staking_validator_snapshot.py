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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
def f64(v): return struct.unpack("<Q", struct.pack("<d", v))[0]
# one lane per token: QNaN, SNaN, -0, +1, -inf, +inf, negative, positive
SRC1 = [0x7FF8000000000001, 0x7FF0000000000001, 0x8000000000000000, f64(1.0), 0xFFF0000000000000, 0x7FF0000000000000, f64(-2.5), f64(2.5)]
TABLE = [0xB14A9523, 0x01234567, 0x89ABCDEF, 0xFEDCBA98, 0x76543210, 0x13579BDF, 0x2468ACE0, 0x0F1E2D3C]
OLD = [f64(100.0 + i) for i in range(8)]
def token_of(x):
    sign, exp, frac = x >> 63, (x >> 52) & 0x7FF, x & ((1 << 52) - 1)
    if exp == 0x7FF and frac: return 0 if frac >> 51 & 1 else 1
    if exp == 0 and not frac: return 2
    if x == f64(1.0): return 3
    if exp == 0x7FF: return 4 if sign else 5
    return 6 if sign else 7
RESP = [None, "src", "qnan", 0xFFF8000000000000, 0xFFF0000000000000, 0x7FF0000000000000, "signinf", 0x8000000000000000, 0, f64(-1.0), f64(1.0), f64(0.5), f64(90.0), 0x3FF921FB54442D18, 0x7FEFFFFFFFFFFFFF, 0xFFEFFFFFFFFFFFFF]
def model(s1, tbl, old, mask, z):
    out = []
    for lane in range(8):
        if not (mask >> lane & 1):
            out.append(0 if z else old[lane]); continue
        x = s1[lane]
        resp = (tbl[lane] >> (4 * token_of(x))) & 0xF
        if resp == 0: out.append(old[lane])
        elif resp == 1: out.append(x)
        elif resp == 2: out.append((x & 0x800FFFFFFFFFFFFF) | 0x7FF8000000000000)
        elif resp == 6: out.append(((x >> 63) << 63) | 0x7FF0000000000000)
        else: out.append(RESP[resp])
    return pack(out)
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 179, 229, 74, 84, 209, 90], 2, ('x', 17), 46130, 7), ([98, 179, 229, 202, 84, 209, 0], 2, ('x', 17), 58, 7), ([98, 19, 253, 207, 84, 255, 255], 15, ('x', 31), 130575, 7), ([98, 179, 133, 73, 84, 192, 1], 0, ('x', 16), 753, 7), ([98, 51, 213, 75, 84, 204, 128], 9, ('x', 20), 65619, 7), ([98, 19, 141, 205, 84, 197, 60], 8, ('x', 29), 30957, 7), ([98, 179, 245, 78, 84, 251, 165], 7, ('x', 19), 84502, 7), ([98, 179, 173, 76, 84, 221, 16], 3, ('x', 21), 8356, 7), ([98, 51, 205, 74, 84, 230, 126], 12, ('x', 22), 64610, 7), ([98, 179, 237, 73, 84, 201, 66], 1, ('x', 17), 33825, 7), ([98, 147, 189, 73, 84, 232, 153], 5, ('x', 24), 78465, 7), ([98, 51, 197, 79, 84, 208, 15], 10, ('x', 16), 7799, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vfixupimmpd", ("x", a), b, 8, cc, size))
                base = [98, 179, 229, 74, 84, 209, 90]
                bad = []
                for idx, val in [(1, 243), (1, 163), (1, 178), (1, 177), (1, 183), (2, 101), (2, 225), (2, 228), (2, 230), (2, 231), (3, 90), (3, 66), (3, 26), (3, 10), (3, 106), (3, 72), (4, 85), (4, 83), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(TABLE)})
                    m.step(dec(mod, [98, 179, 229, 74, 84, 209, 90]))
                    self.assertEqual(m.zmm[2], model(SRC1, TABLE, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, TABLE, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(TABLE)})
                    m.step(dec(mod, [98, 179, 229, 202, 84, 209, 0]))
                    self.assertEqual(m.zmm[2], model(SRC1, TABLE, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 255}, zmm={15: pack(OLD), 0: pack(SRC1), 31: pack(TABLE)})
                m.step(dec(mod, [98, 19, 253, 207, 84, 255, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, TABLE, OLD, 255, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 15: pack(SRC1), 16: pack(TABLE)})
                m.step(dec(mod, [98, 179, 133, 73, 84, 192, 1]))
                self.assertEqual(m.zmm[0], model(SRC1, TABLE, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 5: pack(SRC1), 20: pack(TABLE)})
                m.step(dec(mod, [98, 51, 213, 75, 84, 204, 128]))
                self.assertEqual(m.zmm[9], model(SRC1, TABLE, OLD, 0xAA, 0))
                m = machine(mod, k={5: 255}, zmm={8: pack(OLD), 14: pack(SRC1), 29: pack(TABLE)})
                m.step(dec(mod, [98, 19, 141, 205, 84, 197, 60]))
                self.assertEqual(m.zmm[8], model(SRC1, TABLE, OLD, 255, 1))
                # dest aliases first source (zmm3): read before write
                m = machine(mod, k={2: 255}, zmm={3: pack(SRC1), 17: pack(TABLE)})
                m.step(dec(mod, [98, 179, 229, 74, 84, 217, 90]))
                self.assertEqual(m.zmm[3], model(SRC1, TABLE, SRC1, 255, 0))
                m = machine(mod, k={2: 0xAA}, zmm={3: pack(SRC1), 17: pack(TABLE)})
                m.step(dec(mod, [98, 179, 229, 74, 84, 217, 90]))
                self.assertEqual(m.zmm[3], model(SRC1, TABLE, SRC1, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            tbl = [0xB14A9523] * 8
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(tbl)})
            m.step(dec(mod, [98, 179, 229, 74, 84, 209, 90]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            # tokens 0..7 -> responses 3,2,5,9,10,4,1,11
            self.assertEqual(lanes, [0xFFF8000000000000, 0x7FF8000000000001, 0x7FF0000000000000, f64(-1.0), f64(1.0), 0xFFF0000000000000, f64(-2.5), f64(0.5)])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(tbl)})
            m.step(dec(mod, [98, 179, 229, 74, 84, 209, 90])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(tbl)})
            m.step(dec(mod, [98, 179, 229, 202, 84, 209, 0])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 128}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(tbl)})
            m.step(dec(mod, [98, 179, 229, 74, 84, 209, 90]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), f64(0.5))
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
