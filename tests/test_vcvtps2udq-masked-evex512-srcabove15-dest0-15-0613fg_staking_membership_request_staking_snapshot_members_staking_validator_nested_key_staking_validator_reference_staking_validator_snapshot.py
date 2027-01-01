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
SRC1 = [0, 1069547520, 1075838976, 3223322624, 2143289344, 2139095040, 1333788672, 3212836864, 1056964608, 3204448256, 1080033280, 3227516928, 4286578688, 1333788671, 3201092813, 1325400064]
SRC2 = [2147483648, 1053609165, 1083179008, 3230662656, 1, 1343554297, 1199570944, 3347054592, 1075419546, 1076258406, 3222903194, 3206125978, 1266679808, 1266679809, 2139095039, 1065353216]
SRC3 = [2147483649, 1056964607, 1325400063, 1325400064, 1333788671, 3481272319, 1120468992, 1120600064, 3267952640, 0, 1258291200, 3405774848, 4290772992, 1206984704, 1087373312, 1089470464]
OLD = [3221225472, 3221225473, 3221225474, 3221225475, 3221225476, 3221225477, 3221225478, 3221225479, 3221225480, 3221225481, 3221225482, 3221225483, 3221225484, 3221225485, 3221225486, 3221225487]
INDEF = 1 << 31
def cvt(b):
    f = struct.unpack("<f", struct.pack("<I", b))[0]
    if not math.isfinite(f): return INDEF
    r = round(f)
    if r > (1 << 32) - 1 or r < 0: return INDEF
    return r
def model(s1, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(cvt(s1[lane]))
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 32) - 1))
    return pack32(out)
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 124, 74, 121, 209], 2, ("x", 17), 2, 6), ([98, 177, 124, 202, 121, 209], 2, ("x", 17), 10, 6), ([98, 17, 124, 207, 121, 255], 15, ("x", 31), 15, 6), ([98, 177, 124, 73, 121, 192], 0, ("x", 16), 1, 6), ([98, 49, 124, 75, 121, 204], 9, ("x", 20), 3, 6), ([98, 17, 124, 205, 121, 197], 8, ("x", 29), 13, 6), ([98, 177, 124, 78, 121, 251], 7, ("x", 19), 6, 6), ([98, 177, 124, 76, 121, 221], 3, ("x", 21), 4, 6), ([98, 49, 124, 74, 121, 230], 12, ("x", 22), 2, 6), ([98, 177, 124, 73, 121, 201], 1, ("x", 17), 1, 6), ([98, 145, 124, 73, 121, 232], 5, ("x", 24), 1, 6), ([98, 49, 124, 79, 121, 208], 10, ("x", 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcvtps2udq", ("x", a), b, 16, cc, size))
                base = [98, 177, 124, 74, 121, 209]
                bad = []
                for idx, val in [(1, 178), (1, 176), (1, 179), (1, 241), (1, 161), (1, 185), (2, 125), (2, 126), (2, 127), (2, 109), (2, 61), (3, 106), (3, 42), (3, 10), (3, 90), (3, 66), (3, 72), (4, 0), (4, 255), (4, 90), (4, 94), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack32(OLD), 17: pack32(SRC1), 18: pack32(SRC2)})
                    m.step(dec(mod, [98, 177, 124, 74, 121, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
                    m.step(dec(mod, [98, 177, 124, 202, 121, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 65535}, zmm={15: pack32(OLD), 31: pack32(SRC2)})
                m.step(dec(mod, [98, 17, 124, 207, 121, 255]))
                self.assertEqual(m.zmm[15], model(SRC2, OLD, 65535, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack32(OLD), 16: pack32(SRC3)})
                m.step(dec(mod, [98, 177, 124, 73, 121, 192]))
                self.assertEqual(m.zmm[0], model(SRC3, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack32(OLD), 20: pack32(SRC2)})
                m.step(dec(mod, [98, 49, 124, 75, 121, 204]))
                self.assertEqual(m.zmm[9], model(SRC2, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 65535}, zmm={8: pack32(OLD), 29: pack32(SRC3)})
                m.step(dec(mod, [98, 17, 124, 205, 121, 197]))
                self.assertEqual(m.zmm[8], model(SRC3, OLD, 65535, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 65535}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 124, 74, 121, 209]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes, [0, 2, 2, INDEF, INDEF, INDEF, INDEF, INDEF, 0, 0, 4, INDEF, INDEF, 4294967040, 0, INDEF])
            m = machine(mod, k={2: 65535}, zmm={2: pack32(OLD), 17: pack32(SRC2)})
            m.step(dec(mod, [98, 177, 124, 74, 121, 209]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes, [0, 0, 4, INDEF, 0, INDEF, 65536, INDEF, 2, 3, INDEF, INDEF, 16777216, 16777218, INDEF, 1])
            m = machine(mod, k={2: 65535}, zmm={2: pack32(OLD), 17: pack32(SRC3)})
            m.step(dec(mod, [98, 177, 124, 74, 121, 209]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes, [0, 0, 2147483520, INDEF, 4294967040, INDEF, 100, 102, INDEF, 0, 8388608, INDEF, INDEF, 123456, 6, 8])
            m = machine(mod, k={2: 0}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 124, 74, 121, 209])); self.assertEqual(m.zmm[2], pack32(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 124, 202, 121, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 32768}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 124, 74, 121, 209]))
            self.assertEqual((m.zmm[2] >> 480) & ((1 << 32) - 1), INDEF)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack32(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
