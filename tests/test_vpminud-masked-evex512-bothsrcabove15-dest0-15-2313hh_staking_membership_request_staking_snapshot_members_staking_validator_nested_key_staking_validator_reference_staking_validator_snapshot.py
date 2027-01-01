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
SRC1 = [2147483647, 4294967295, 324508639, 343597382, 362686125, 381774868, 400863611, 419952354, 439041097, 458129840, 477218583, 496307326, 515396069, 534484812, 553573555, 572662298]
SRC2 = [2147483648, 1, 820815972, 944892805, 1068969638, 1193046471, 1317123304, 1441200137, 1565276970, 1689353803, 1813430636, 1937507469, 2061584302, 2185661135, 2309737968, 2433814801]
OLD = [2694881280, 2694881281, 2694881282, 2694881283, 2694881284, 2694881285, 2694881286, 2694881287, 2694881288, 2694881289, 2694881290, 2694881291, 2694881292, 2694881293, 2694881294, 2694881295]
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(min(src1[lane], src2[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 66, 59, 210], 2, ('x', 18), 274, 6), ([98, 178, 117, 194, 59, 210], 2, ('x', 18), 282, 6), ([98, 18, 5, 199, 59, 255], 15, ('x', 31), 511, 6), ([98, 178, 125, 65, 59, 192], 0, ('x', 16), 257, 6), ([98, 50, 21, 67, 59, 204], 9, ('x', 20), 467, 6), ([98, 18, 93, 197, 59, 197], 8, ('x', 29), 333, 6), ([98, 178, 29, 70, 59, 251], 7, ('x', 19), 454, 6), ([98, 178, 13, 68, 59, 221], 3, ('x', 21), 484, 6), ([98, 50, 101, 66, 59, 230], 12, ('x', 22), 306, 6), ([98, 178, 117, 65, 59, 201], 1, ('x', 17), 273, 6), ([98, 146, 61, 65, 59, 232], 5, ('x', 24), 385, 6), ([98, 50, 5, 71, 59, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpminud", ("x", a), b, 64, cc, size))
                base = [98, 178, 117, 66, 59, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 58), (4, 60), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 255, 65280, 4660]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 117, 66, 59, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 117, 194, 59, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={31: pack(SRC1)})
                m.step(dec(mod, [98, 18, 5, 199, 59, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 0xFFFF, 1))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack(SRC2)})
                m.step(dec(mod, [98, 178, 125, 65, 59, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, [0] * 16, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 50, 21, 67, 59, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, [0] * 16, 0xAAAA, 0))
                m = machine(mod, k={5: 0xFFFF}, zmm={20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 18, 93, 197, 59, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 0xFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 59, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, 0x00000001)
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFFFFFF, OLD[2])
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 59, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, 0x7FFFFFFF)
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, 0x00000001)
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, min(SRC1[15], SRC2[15]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0xFFFF, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 59, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 194, 59, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1<<15}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 59, 210]))
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, min(SRC1[15], SRC2[15]))
            self.assertEqual(m.zmm[2] & ((1<<480)-1), pack(OLD) & ((1<<480)-1))
if __name__ == "__main__": unittest.main()
