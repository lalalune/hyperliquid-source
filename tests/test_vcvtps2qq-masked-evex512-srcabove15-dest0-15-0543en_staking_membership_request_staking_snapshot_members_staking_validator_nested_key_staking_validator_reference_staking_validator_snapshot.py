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
SRC1 = [0, 1069547520, 1075838976, 3223322624, 2143289344, 2139095040, 1593835520, 3741319168]
SRC2 = [1056964608, 3204448256, 1080033280, 3227516928, 4286578688, 1594541859, 3742025507, 1290500515]
SRC3 = [2147483648, 71362, 1056964607, 1501560832, 1585446912, 3732930560, 1325400064, 3472883712]
OLD = [13835058055282163712, 13835058055282163713, 13835058055282163714, 13835058055282163715, 13835058055282163716, 13835058055282163717, 13835058055282163718, 13835058055282163719]
INDEF = 1 << 63
def cvt(b):
    f = struct.unpack("<f", struct.pack("<I", b))[0]
    if not math.isfinite(f): return INDEF
    r = round(f)
    if r > (1 << 63) - 1 or r < -(1 << 63): return INDEF
    return r & ((1 << 64) - 1)
def model(s1, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(cvt(s1[lane]))
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 64) - 1))
    return pack64(out)
GARBAGE = 0xDEADBEEFCAFEBABE << 256
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 125, 74, 123, 209], 2, ("x", 17), 2, 6), ([98, 177, 125, 202, 123, 209], 2, ("x", 17), 10, 6), ([98, 17, 125, 207, 123, 255], 15, ("x", 31), 15, 6), ([98, 177, 125, 73, 123, 192], 0, ("x", 16), 1, 6), ([98, 49, 125, 75, 123, 204], 9, ("x", 20), 3, 6), ([98, 17, 125, 205, 123, 197], 8, ("x", 29), 13, 6), ([98, 177, 125, 78, 123, 251], 7, ("x", 19), 6, 6), ([98, 177, 125, 76, 123, 221], 3, ("x", 21), 4, 6), ([98, 49, 125, 74, 123, 230], 12, ("x", 22), 2, 6), ([98, 177, 125, 73, 123, 201], 1, ("x", 17), 1, 6), ([98, 145, 125, 73, 123, 232], 5, ("x", 24), 1, 6), ([98, 49, 125, 79, 123, 208], 10, ("x", 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcvtps2qq", ("x", a), b, 8, cc, size))
                base = [98, 177, 125, 74, 123, 209]
                bad = []
                for idx, val in [(1, 178), (1, 176), (1, 179), (1, 241), (1, 161), (1, 185), (2, 124), (2, 126), (2, 127), (2, 109), (2, 61), (3, 106), (3, 42), (3, 10), (3, 90), (3, 66), (3, 72), (4, 0), (4, 255), (4, 90), (4, 94), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack64(OLD), 17: pack32(SRC1) | GARBAGE, 18: pack32(SRC2)})
                    m.step(dec(mod, [98, 177, 125, 74, 123, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack64(OLD), 17: pack32(SRC1) | GARBAGE})
                    m.step(dec(mod, [98, 177, 125, 202, 123, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 255}, zmm={15: pack64(OLD), 31: pack32(SRC2) | GARBAGE})
                m.step(dec(mod, [98, 17, 125, 207, 123, 255]))
                self.assertEqual(m.zmm[15], model(SRC2, OLD, 255, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack64(OLD), 16: pack32(SRC3)})
                m.step(dec(mod, [98, 177, 125, 73, 123, 192]))
                self.assertEqual(m.zmm[0], model(SRC3, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack64(OLD), 20: pack32(SRC2)})
                m.step(dec(mod, [98, 49, 125, 75, 123, 204]))
                self.assertEqual(m.zmm[9], model(SRC2, OLD, 0xAA, 0))
                m = machine(mod, k={5: 255}, zmm={8: pack64(OLD), 29: pack32(SRC3)})
                m.step(dec(mod, [98, 17, 125, 205, 123, 197]))
                self.assertEqual(m.zmm[8], model(SRC3, OLD, 255, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 255}, zmm={2: pack64(OLD), 17: pack32(SRC1) | GARBAGE})
            m.step(dec(mod, [98, 177, 125, 74, 123, 209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [0, 2, 2, (1 << 64) - 2, INDEF, INDEF, INDEF, INDEF])
            m = machine(mod, k={2: 255}, zmm={2: pack64(OLD), 17: pack32(SRC2)})
            m.step(dec(mod, [98, 177, 125, 74, 123, 209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [0, 0, 4, (1 << 64) - 4, INDEF, INDEF, INDEF, 123456792])
            m = machine(mod, k={2: 255}, zmm={2: pack64(OLD), 17: pack32(SRC3)})
            m.step(dec(mod, [98, 177, 125, 74, 123, 209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [0, 0, 0, 4503599627370496, 4611686018427387904, (1 << 64) - 4611686018427387904, 2147483648, (1 << 64) - 2147483648])
            m = machine(mod, k={2: 0}, zmm={2: pack64(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 125, 74, 123, 209])); self.assertEqual(m.zmm[2], pack64(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack64(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 125, 202, 123, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 128}, zmm={2: pack64(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 125, 74, 123, 209]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), INDEF)
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack64(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
