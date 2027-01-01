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
SRC1 = [0, 1, -1, 2147483647, -2147483648, -2147483647, 2, -2]
SRC2 = [3, -10, 1000000, -1000000, 2147483647, -2147483648, 123456789, -987654321]
SRC3 = [-5, 7, 16777217, -16777217, 33554433, -33554433, 2147483647, -1]
OLD = [13835058055282163712, 13835058055282163713, 13835058055282163714, 13835058055282163715, 13835058055282163716, 13835058055282163717, 13835058055282163718, 13835058055282163719]
def cvt(u):
    return struct.unpack("<Q", struct.pack("<d", float(struct.unpack("<i", struct.pack("<I", u & ((1 << 32) - 1)))[0])))[0]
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
                for raw, a, b, cc, size in [([98, 177, 126, 74, 230, 209], 2, ("x", 17), 2, 6), ([98, 177, 126, 202, 230, 209], 2, ("x", 17), 10, 6), ([98, 17, 126, 207, 230, 255], 15, ("x", 31), 15, 6), ([98, 177, 126, 73, 230, 192], 0, ("x", 16), 1, 6), ([98, 49, 126, 75, 230, 204], 9, ("x", 20), 3, 6), ([98, 17, 126, 205, 230, 197], 8, ("x", 29), 13, 6), ([98, 177, 126, 78, 230, 251], 7, ("x", 19), 6, 6), ([98, 177, 126, 76, 230, 221], 3, ("x", 21), 4, 6), ([98, 49, 126, 74, 230, 230], 12, ("x", 22), 2, 6), ([98, 177, 126, 73, 230, 201], 1, ("x", 17), 1, 6), ([98, 145, 126, 73, 230, 232], 5, ("x", 24), 1, 6), ([98, 49, 126, 79, 230, 208], 10, ("x", 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcvtdq2pd", ("x", a), b, 8, cc, size))
                base = [98, 177, 126, 74, 230, 209]
                bad = []
                for idx, val in [(1, 178), (1, 176), (1, 179), (1, 241), (1, 161), (1, 185), (2, 124), (2, 125), (2, 127), (2, 254), (2, 110), (2, 62), (3, 106), (3, 42), (3, 10), (3, 90), (3, 66), (3, 72), (4, 0), (4, 255), (4, 122), (4, 231), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack64(OLD), 17: pack32(SRC1) | GARBAGE, 18: pack32(SRC2)})
                    m.step(dec(mod, [98, 177, 126, 74, 230, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack64(OLD), 17: pack32(SRC1) | GARBAGE})
                    m.step(dec(mod, [98, 177, 126, 202, 230, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 255}, zmm={15: pack64(OLD), 31: pack32(SRC2) | GARBAGE})
                m.step(dec(mod, [98, 17, 126, 207, 230, 255]))
                self.assertEqual(m.zmm[15], model(SRC2, OLD, 255, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack64(OLD), 16: pack32(SRC3)})
                m.step(dec(mod, [98, 177, 126, 73, 230, 192]))
                self.assertEqual(m.zmm[0], model(SRC3, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack64(OLD), 20: pack32(SRC2)})
                m.step(dec(mod, [98, 49, 126, 75, 230, 204]))
                self.assertEqual(m.zmm[9], model(SRC2, OLD, 0xAA, 0))
                m = machine(mod, k={5: 255}, zmm={8: pack64(OLD), 29: pack32(SRC3)})
                m.step(dec(mod, [98, 17, 126, 205, 230, 197]))
                self.assertEqual(m.zmm[8], model(SRC3, OLD, 255, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 255}, zmm={2: pack64(OLD), 17: pack32(SRC1) | GARBAGE})
            m.step(dec(mod, [98, 177, 126, 74, 230, 209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [0, 4607182418800017408, 13830554455654793216, 4746794007244308480, 13970166044103278592, 13970166044099084288, 4611686018427387904, 13835058055282163712])
            m = machine(mod, k={2: 255}, zmm={2: pack64(OLD), 17: pack32(SRC2)})
            m.step(dec(mod, [98, 177, 126, 74, 230, 209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [4613937818241073152, 13845191154443747328, 4696837146684686336, 13920209183539462144, 4746794007244308480, 13970166044103278592, 4728057454347157504, 13964940290159542272])
            m = machine(mod, k={2: 255}, zmm={2: pack64(OLD), 17: pack32(SRC3)})
            m.step(dec(mod, [98, 177, 126, 74, 230, 209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [13840687554816376832, 4619567317775286272, 4715268810125344768, 13938640846980120576, 4719772409618497536, 13943144446473273344, 4746794007244308480, 13830554455654793216])
            m = machine(mod, k={2: 0}, zmm={2: pack64(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 126, 74, 230, 209])); self.assertEqual(m.zmm[2], pack64(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack64(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 126, 202, 230, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 128}, zmm={2: pack64(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 126, 74, 230, 209]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), 13835058055282163712)
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack64(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
