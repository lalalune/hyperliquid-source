import math, struct, sys, unittest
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
def pack32(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
def pack64(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC1 = [0, 2147483648, 1072902963, 3220386611, 1075838976, 3223322624, 1325400063, 3472883712, 1325400064, 3472883713, 2139095040, 4286578688, 2143289344, 1343554297, 3491037945, 1206984800]
SRC2 = [1082088489, 3229572137, 1232348168, 3379831816, 1266679808, 3414163456, 1199570918, 3347054566, 228737632, 2376221280, 1065336439, 3212820087, 1325400063, 3472883712, 1315859240, 3463342888]
SRC3 = [3232759808, 1089470464, 1266679808, 3414163456, 1275068416, 3422552064, 1325400063, 3217031168, 1056964608, 3204448256, 1123549053, 3271032701, 1315859240, 3463342888, 2143289344, 2139095040]
OLD = [3237998080, 3237998081, 3237998082, 3237998083, 3237998084, 3237998085, 3237998086, 3237998087, 3237998088, 3237998089, 3237998090, 3237998091, 3237998092, 3237998093, 3237998094, 3237998095]
def cvt(u):
    f = struct.unpack("<f", struct.pack("<I", u & 0xFFFFFFFF))[0]
    if math.isnan(f) or math.isinf(f): return 0x80000000
    t = math.trunc(f)
    if t > 2147483647 or t < -2147483648: return 0x80000000
    return t & 0xFFFFFFFF
def model(s1, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(cvt(s1[lane]))
        elif z: out.append(0)
        else: out.append(old[lane] & 0xFFFFFFFF)
    return pack32(out)
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 126, 74, 91, 209], 2, ("x", 17), 2, 6), ([98, 177, 126, 202, 91, 209], 2, ("x", 17), 10, 6), ([98, 17, 126, 207, 91, 255], 15, ("x", 31), 15, 6), ([98, 177, 126, 73, 91, 192], 0, ("x", 16), 1, 6), ([98, 49, 126, 75, 91, 204], 9, ("x", 20), 3, 6), ([98, 17, 126, 205, 91, 197], 8, ("x", 29), 13, 6), ([98, 177, 126, 78, 91, 251], 7, ("x", 19), 6, 6), ([98, 177, 126, 76, 91, 221], 3, ("x", 21), 4, 6), ([98, 49, 126, 74, 91, 230], 12, ("x", 22), 2, 6), ([98, 177, 126, 73, 91, 201], 1, ("x", 17), 1, 6), ([98, 145, 126, 73, 91, 232], 5, ("x", 24), 1, 6), ([98, 49, 126, 79, 91, 208], 10, ("x", 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcvttps2dq", ("x", a), b, 16, cc, size))
                base = [98, 177, 126, 74, 91, 209]
                bad = []
                for idx, val in [(1, 178), (1, 176), (1, 179), (1, 241), (1, 161), (1, 185), (2, 124), (2, 125), (2, 127), (2, 254), (2, 110), (2, 62), (3, 106), (3, 42), (3, 10), (3, 90), (3, 66), (3, 72), (4, 0), (4, 255), (4, 90), (4, 230), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack32(OLD), 17: pack32(SRC1), 18: pack32(SRC2)})
                    m.step(dec(mod, [98, 177, 126, 74, 91, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
                    m.step(dec(mod, [98, 177, 126, 202, 91, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={15: pack32(OLD), 31: pack32(SRC2)})
                m.step(dec(mod, [98, 17, 126, 207, 91, 255]))
                self.assertEqual(m.zmm[15], model(SRC2, OLD, 0xFFFF, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack32(OLD), 16: pack32(SRC3)})
                m.step(dec(mod, [98, 177, 126, 73, 91, 192]))
                self.assertEqual(m.zmm[0], model(SRC3, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack32(OLD), 20: pack32(SRC2)})
                m.step(dec(mod, [98, 49, 126, 75, 91, 204]))
                self.assertEqual(m.zmm[9], model(SRC2, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 0xFFFF}, zmm={8: pack32(OLD), 29: pack32(SRC3)})
                m.step(dec(mod, [98, 17, 126, 205, 91, 197]))
                self.assertEqual(m.zmm[8], model(SRC3, OLD, 0xFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 126, 74, 91, 209]))
            lanes = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes, [0, 0, 1, 4294967295, 2, 4294967294, 2147483520, 2147483648, 2147483648, 2147483648, 2147483648, 2147483648, 2147483648, 2147483648, 2147483648, 123456])
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack32(OLD), 17: pack32(SRC2)})
            m.step(dec(mod, [98, 177, 126, 74, 91, 209]))
            lanes = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes, [3, 4294967293, 1000000, 4293967296, 16777216, 4278190080, 65535, 4294901761, 0, 0, 0, 0, 2147483520, 2147483648, 1000000000, 3294967296])
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack32(OLD), 17: pack32(SRC3)})
            m.step(dec(mod, [98, 177, 126, 74, 91, 209]))
            lanes = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes, [4294967291, 7, 16777216, 4278190080, 33554432, 4261412864, 2147483520, 4294967295, 0, 0, 123, 4294967173, 1000000000, 3294967296, 2147483648, 2147483648])
            m = machine(mod, k={2: 0}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 126, 74, 91, 209])); self.assertEqual(m.zmm[2], pack32(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 126, 202, 91, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x8000}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 126, 74, 91, 209]))
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, 123456)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack32(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
