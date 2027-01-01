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
SRC1 = [0, 4607182418800017408, 13830554455654793216, 4609434218613702656, 13836183955189006336, 4715268809856909312, 4715268810125344768, 9223372036854775808]
SRC2 = [4615063718147915776, 13845331891932102656, 4756540486875873280, 13680665593942359483, 5183643170566569984, 5190260616003865117, 14413632652858640925, 9218868437227405312]
SRC3 = [18442240474082181120, 9221120237041090560, 18444492273895866368, 4039728865751334912, 3936137728114922858, 3931634128487552362, 3939677164915737959, 4683220299150161609]
OLD = [1065353217, 1065353218, 1065353219, 1065353220, 1065353221, 1065353222, 1065353223, 1065353224]
def cvt(u):
    x = struct.unpack("<d", struct.pack("<Q", u & ((1 << 64) - 1)))[0]
    if math.isnan(x): return ("nan", 1 if math.copysign(1.0, x) < 0 else 0)
    try:
        return struct.unpack("<I", struct.pack("<f", x))[0]
    except OverflowError:
        return 0xFF800000 if x < 0 else 0x7F800000
def expected(s1, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(cvt(s1[lane]))
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 32) - 1))
    return out
GARBAGE = 0xDEADBEEFCAFEBABE << 256
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def assert_result(self, actual, exp):
        # NaN lanes: only quiet-NaN class and sign are
        # asserted, never an exact payload.
        self.assertEqual(actual >> 256, 0)
        for lane in range(8):
            got = (actual >> (32 * lane)) & ((1 << 32) - 1)
            want = exp[lane]
            if isinstance(want, tuple):
                self.assertEqual(got >> 31, want[1])
                self.assertEqual((got >> 23) & 0xFF, 0xFF)
                self.assertTrue(got & 0x400000)
                self.assertTrue(got & 0x7FFFFF)
            else:
                self.assertEqual(got, want)
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 253, 74, 90, 209], 2, ("x", 17), 2, 6), ([98, 177, 253, 202, 90, 209], 2, ("x", 17), 10, 6), ([98, 17, 253, 207, 90, 255], 15, ("x", 31), 15, 6), ([98, 177, 253, 73, 90, 192], 0, ("x", 16), 1, 6), ([98, 49, 253, 75, 90, 204], 9, ("x", 20), 3, 6), ([98, 17, 253, 205, 90, 197], 8, ("x", 29), 13, 6), ([98, 177, 253, 78, 90, 251], 7, ("x", 19), 6, 6), ([98, 177, 253, 76, 90, 221], 3, ("x", 21), 4, 6), ([98, 49, 253, 74, 90, 230], 12, ("x", 22), 2, 6), ([98, 177, 253, 73, 90, 201], 1, ("x", 17), 1, 6), ([98, 145, 253, 73, 90, 232], 5, ("x", 24), 1, 6), ([98, 49, 253, 79, 90, 208], 10, ("x", 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcvtpd2ps", ("x", a), b, 8, cc, size))
                base = [98, 177, 253, 74, 90, 209]
                bad = []
                for idx, val in [(1, 178), (1, 176), (1, 179), (1, 241), (1, 161), (1, 185), (2, 254), (2, 252), (2, 255), (2, 125), (2, 189), (2, 249), (3, 106), (3, 42), (3, 10), (3, 90), (3, 66), (3, 72), (4, 0), (4, 255), (4, 91), (4, 89), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack32(OLD) | GARBAGE, 17: pack64(SRC1), 18: pack64(SRC2)})
                    m.step(dec(mod, [98, 177, 253, 74, 90, 209]))
                    self.assert_result(m.zmm[2], expected(SRC1, OLD, mask, 0))
                    self.assertEqual(m.xmm[2], m.zmm[2] & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack32(OLD) | GARBAGE, 17: pack64(SRC3)})
                    m.step(dec(mod, [98, 177, 253, 202, 90, 209]))
                    self.assert_result(m.zmm[2], expected(SRC3, OLD, mask, 1))
                m = machine(mod, k={7: 255}, zmm={15: pack32(OLD) | GARBAGE, 31: pack64(SRC2)})
                m.step(dec(mod, [98, 17, 253, 207, 90, 255]))
                self.assert_result(m.zmm[15], expected(SRC2, OLD, 255, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack32(OLD), 16: pack64(SRC3)})
                m.step(dec(mod, [98, 177, 253, 73, 90, 192]))
                self.assert_result(m.zmm[0], expected(SRC3, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack32(OLD), 20: pack64(SRC2)})
                m.step(dec(mod, [98, 49, 253, 75, 90, 204]))
                self.assert_result(m.zmm[9], expected(SRC2, OLD, 0xAA, 0))
                m = machine(mod, k={5: 255}, zmm={8: pack32(OLD), 29: pack64(SRC1)})
                m.step(dec(mod, [98, 17, 253, 205, 90, 197]))
                self.assert_result(m.zmm[8], expected(SRC1, OLD, 255, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 255}, zmm={2: pack32(OLD) | GARBAGE, 17: pack64(SRC1)})
            m.step(dec(mod, [98, 177, 253, 74, 90, 209]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(8)]
            self.assertEqual(lanes, [0, 1065353216, 3212836864, 1069547520, 3223322624, 1266679808, 1266679808, 2147483648])
            self.assertEqual(m.zmm[2] >> 256, 0)
            m = machine(mod, k={2: 255}, zmm={2: pack32(OLD), 17: pack64(SRC2)})
            m.step(dec(mod, [98, 177, 253, 74, 90, 209]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(8)]
            self.assertEqual(lanes, [1080033280, 3240361984, 1343554297, 2933647103, 2139095039, 2139095040, 4286578688, 2139095040])
            m = machine(mod, k={2: 255}, zmm={2: pack32(OLD), 17: pack64(SRC3)})
            m.step(dec(mod, [98, 177, 253, 74, 90, 209]))
            self.assertEqual(m.zmm[2] & ((1 << 32) - 1), 4286578688)
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(8)]
            self.assertEqual(lanes[3:], [8388608, 1, 0, 2, 1206984805])
            for lane, sign in [(1, 0), (2, 1)]:
                self.assertEqual(lanes[lane] >> 31, sign)
                self.assertEqual((lanes[lane] >> 23) & 0xFF, 0xFF)
                self.assertTrue(lanes[lane] & 0x400000)
            ties = [struct.unpack("<Q", struct.pack("<d", x))[0] for x in [1 + 2 ** -24, 1 + 3 * 2 ** -24, 2 ** -150, 3 * 2 ** -150, 0.0, 0.0, 0.0, 0.0]]
            m = machine(mod, k={2: 255}, zmm={2: pack32(OLD), 17: pack64(ties)})
            m.step(dec(mod, [98, 177, 253, 74, 90, 209]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(8)]
            self.assertEqual(lanes[:4], [1065353216, 1065353218, 0, 2])
            m = machine(mod, k={2: 0}, zmm={2: pack32(OLD) | GARBAGE, 17: pack64(SRC1)})
            m.step(dec(mod, [98, 177, 253, 74, 90, 209])); self.assertEqual(m.zmm[2], pack32(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack32(OLD) | GARBAGE, 17: pack64(SRC1)})
            m.step(dec(mod, [98, 177, 253, 202, 90, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 128}, zmm={2: pack32(OLD) | GARBAGE, 17: pack64(SRC1)})
            m.step(dec(mod, [98, 177, 253, 74, 90, 209]))
            self.assertEqual((m.zmm[2] >> 224) & ((1 << 32) - 1), 2147483648)
            self.assertEqual(m.zmm[2] & ((1 << 224) - 1), pack32(OLD) & ((1 << 224) - 1))
if __name__ == "__main__": unittest.main()
