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
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
OLD = [4352, 4369, 4898, 4915, 5444, 5461, 5990, 6007]
T1 = [65523, 2, 4657, 8, 65532, 5, 6, 15]
T2 = [23040, 23313, 23074, 23347, 24132, 24405, 24166, 24439]
def model(t1, t2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            out.append(t2[t1[lane] & 7])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg128BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 2, 141, 210], 2, ('x', 18), 274, 6), ([98, 178, 245, 130, 141, 210], 2, ('x', 18), 282, 6), ([98, 18, 133, 135, 141, 255], 15, ('x', 31), 511, 6), ([98, 178, 253, 1, 141, 192], 0, ('x', 16), 257, 6), ([98, 50, 149, 3, 141, 204], 9, ('x', 20), 467, 6), ([98, 18, 189, 133, 141, 197], 8, ('x', 29), 397, 6), ([98, 178, 229, 6, 141, 249], 7, ('x', 17), 310, 6), ([98, 178, 213, 4, 141, 222], 3, ('x', 22), 340, 6), ([98, 18, 205, 2, 141, 230], 12, ('x', 30), 354, 6), ([98, 146, 245, 1, 141, 201], 1, ('x', 25), 273, 6), ([98, 178, 189, 1, 141, 232], 5, ('x', 16), 385, 6), ([98, 50, 133, 7, 141, 210], 10, ('x', 18), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermw", ("x", a), b, 8, cc, size))
                base = [98, 178, 245, 2, 141, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 162), (1, 242), (1, 186), (1, 182), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 34), (3, 66), (3, 98), (3, 0), (3, 18), (3, 10), (4, 142), (4, 22), (4, 54), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 15, 4351, 165]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 200), 17: pack(T1), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 245, 2, 141, 210]))
                    self.assertEqual(m.zmm[2], model(T1, T2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(T1, T2, OLD, mask, 0), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 200), 17: pack(T1), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 245, 130, 141, 210]))
                    self.assertEqual(m.zmm[2], model(T1, T2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(OLD), 31: pack(T1)})
                m.step(dec(mod, [98, 18, 133, 135, 141, 255]))
                self.assertEqual(m.zmm[15], model(T1, T1, OLD, 0xFF, 1))
                m = machine(mod, k={1: 0xF0}, zmm={0: pack(OLD), 16: pack(T1)})
                m.step(dec(mod, [98, 178, 253, 1, 141, 192]))
                self.assertEqual(m.zmm[0], model(T1, T1, OLD, 0xF0, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 29: pack(T1), 20: pack(T2)})
                m.step(dec(mod, [98, 50, 149, 3, 141, 204]))
                self.assertEqual(m.zmm[9], model(T1, T2, OLD, 0xAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={8: pack(OLD), 24: pack(T1), 29: pack(T2)})
                m.step(dec(mod, [98, 18, 189, 133, 141, 197]))
                self.assertEqual(m.zmm[8], model(T1, T2, OLD, 0xFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD) | (0xFF << 200), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 245, 2, 141, 210]))
            self.assertEqual(m.zmm[2], model(T1, T2, OLD, 0xFF, 0))
            # index 0xFFF3 & 7 -> data[3]; 2 -> data[2]; 0x31&7=1; 8&7=0
            self.assertEqual(m.zmm[2] & 0xFFFF, T2[3])
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, T2[2])
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFF, T2[1])
            self.assertEqual((m.zmm[2] >> 48) & 0xFFFF, T2[0])
            self.assertEqual((m.zmm[2] >> 112) & 0xFFFF, T2[7])
            self.assertEqual(m.zmm[2] >> 128, 0)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 245, 2, 141, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 245, 130, 141, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAA}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 245, 130, 141, 210]))
            self.assertEqual(m.zmm[2], model(T1, T2, OLD, 0xAA, 1))
if __name__ == "__main__": unittest.main()
