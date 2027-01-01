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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
SRC = [0, 1065353216, 1082130432, 1091567616, 1073741824, 1048576000, 1098907648, 1120403456, 3212836864, 2147483648, 2139095040, 4286578688, 2143289344, 2139095041, 1056964608, 1199570944]
OLD = [2684354560, 2684354561, 2684354562, 2684354563, 2684354564, 2684354565, 2684354566, 2684354567, 2684354568, 2684354569, 2684354570, 2684354571, 2684354572, 2684354573, 2684354574, 2684354575]
def sqrt32(bits):
    val = struct.unpack("<f", struct.pack("<I", bits))[0]
    if math.isnan(val): return bits | 0x00400000
    if val < 0: return 0xFFC00000
    return struct.unpack("<I", struct.pack("<f", math.sqrt(val)))[0]
def model(src, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(sqrt32(src[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15Dest0_15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 124, 75, 81, 209], 2, ('x', 17), 3, 6), ([98, 177, 124, 203, 81, 209], 2, ('x', 17), 11, 6), ([98, 17, 124, 207, 81, 255], 15, ('x', 31), 15, 6), ([98, 177, 124, 73, 81, 192], 0, ('x', 16), 1, 6), ([98, 49, 124, 75, 81, 204], 9, ('x', 20), 3, 6), ([98, 17, 124, 205, 81, 197], 8, ('x', 29), 13, 6), ([98, 177, 124, 78, 81, 251], 7, ('x', 19), 6, 6), ([98, 177, 124, 76, 81, 221], 3, ('x', 21), 4, 6), ([98, 49, 124, 74, 81, 230], 12, ('x', 22), 2, 6), ([98, 177, 124, 73, 81, 201], 1, ('x', 17), 1, 6), ([98, 145, 124, 73, 81, 232], 5, ('x', 24), 1, 6), ([98, 49, 124, 79, 81, 208], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vsqrtps", ("x", a), b, 4, cc, size))
                base = [98, 177, 124, 75, 81, 209]
                bad = []
                for idx, val in [(1, 241), (1, 161), (1, 178), (1, 176), (1, 179), (2, 252), (2, 116), (2, 125), (2, 126), (2, 127), (2, 120), (3, 11), (3, 43), (3, 107), (3, 83), (3, 67), (3, 72), (4, 80), (4, 82), (4, 0), (4, 255), (5, 145), (5, 81), (5, 17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x1234]:
                    m = machine(mod, k={3: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 124, 75, 81, 209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 124, 203, 81, 209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 65535}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 17, 124, 207, 81, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 65535, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 177, 124, 73, 81, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 49, 124, 75, 81, 204]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 0x0F0F}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 17, 124, 205, 81, 197]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 0x0F0F, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: 65535}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 124, 75, 81, 209]))
            self.assertEqual([m.zmm[2] >> (32 * i) & 0xFFFFFFFF for i in range(16)],
                             [0x00000000, 0x3F800000, 0x40000000, 0x40400000, 0x3FB504F3, 0x3F000000, 0x40800000, 0x41200000, 0xFFC00000, 0x80000000, 0x7F800000, 0xFFC00000, 0x7FC00000, 0x7FC00001, 0x3F3504F3, 0x43800000])
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 124, 75, 81, 209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 124, 203, 81, 209])); self.assertEqual(m.zmm[2], 0)
            # negative finite and -inf give indefinite QNaN; -0 keeps sign
            m = machine(mod, k={3: 0x0B00}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 124, 75, 81, 209]))
            self.assertEqual(m.zmm[2] >> 256 & 0xFFFFFFFF, 0xFFC00000)
            self.assertEqual(m.zmm[2] >> 288 & 0xFFFFFFFF, 0x80000000)
            self.assertEqual(m.zmm[2] >> 352 & 0xFFFFFFFF, 0xFFC00000)
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, OLD[0])
            m = machine(mod, k={3: 0x4000}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 124, 203, 81, 209]))
            self.assertEqual(m.zmm[2], 0x3F3504F3 << 448)
if __name__ == "__main__": unittest.main()
