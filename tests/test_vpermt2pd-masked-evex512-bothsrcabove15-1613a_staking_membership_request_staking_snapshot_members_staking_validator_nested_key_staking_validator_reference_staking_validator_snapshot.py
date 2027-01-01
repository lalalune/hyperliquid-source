import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import sys, unittest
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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
IDX = [0, 9, 15, 8, 7, 18446744073709551601, 10, 3]
T1 = [40960, 40961, 40962, 40963, 40964, 40965, 40966, 40967]
T2 = [45056, 45057, 45058, 45059, 45060, 45061, 45062, 45063]
def model(idx, t1, t2, mask, z):
    # Old dest is table1, EVEX.vvvv source is index,
    # r/m source is table2.
    out = []
    for lane in range(8):
        i = idx[lane] & 0xF
        if mask >> lane & 1: out.append((t1 if i < 8 else t2)[i & 7])
        elif z: out.append(0)
        else: out.append(t1[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 66, 127, 210], 2, ('x', 18), 274, 6), ([98, 178, 245, 194, 127, 210], 2, ('x', 18), 282, 6), ([98, 18, 133, 199, 127, 255], 15, ('x', 31), 511, 6), ([98, 178, 253, 65, 127, 192], 0, ('x', 16), 257, 6), ([98, 50, 181, 67, 127, 204], 9, ('x', 20), 403, 6), ([98, 50, 149, 197, 127, 193], 8, ('x', 17), 477, 6), ([98, 146, 229, 70, 127, 254], 7, ('x', 30), 310, 6), ([98, 178, 213, 68, 127, 222], 3, ('x', 22), 340, 6), ([98, 50, 205, 66, 127, 231], 12, ('x', 23), 354, 6), ([98, 178, 245, 65, 127, 200], 1, ('x', 16), 273, 6), ([98, 146, 253, 65, 127, 239], 5, ('x', 31), 257, 6), ([98, 50, 133, 71, 127, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2pd", ("x", a), b, 8, cc, size))
                base = [98, 178, 245, 66, 127, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 126), (4, 119), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 15, 1048831, 60]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(T1) | (0xFF << 512), 17: pack(IDX), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 245, 66, 127, 210]))
                    self.assertEqual(m.zmm[2], model(IDX, T1, T2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(IDX, T1, T2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(T1) | (0xFF << 512), 17: pack(IDX), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 245, 194, 127, 210]))
                    self.assertEqual(m.zmm[2], model(IDX, T1, T2, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(T1), 31: pack(IDX)})
                # index source == table2 == zmm31 here
                m.step(dec(mod, [98, 18, 133, 199, 127, 255]))
                self.assertEqual(m.zmm[15], model(IDX, T1, IDX, 0xFF, 1))
                m = machine(mod, k={1: 0xF0}, zmm={0: pack(T1), 16: pack(IDX)})
                # index source == table2 == zmm16 here
                m.step(dec(mod, [98, 178, 253, 65, 127, 192]))
                self.assertEqual(m.zmm[0], model(IDX, T1, IDX, 0xF0, 0))
    def test_anchors(self):
        for mod in MODULES:
            # Old dest is table1, vvvv is index: lane0
            # idx0 -> T1[0], lane1 idx9 -> T2[1], lane2
            # idx15 -> T2[7], lane3 idx8 -> T2[0],
            # lane5 idx..1 -> T1[1] (high bits ignored).
            m = machine(mod, k={2: 0}, zmm={2: pack(T1), 17: pack(IDX), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 245, 66, 127, 210]))
            self.assertEqual(m.zmm[2], pack(T1))
            m = machine(mod, k={2: 0}, zmm={2: pack(T1), 17: pack(IDX), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 245, 194, 127, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(T1), 17: pack(IDX), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 245, 66, 127, 210]))
            self.assertEqual(m.zmm[2], model(IDX, T1, T2, 0xFF, 0))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFFFFFFFFFF, T1[0])
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFFFFFFFFFFFFFF, T2[1])
            self.assertEqual((m.zmm[2] >> 128) & 0xFFFFFFFFFFFFFFFF, T2[7])
            self.assertEqual((m.zmm[2] >> 192) & 0xFFFFFFFFFFFFFFFF, T2[0])
            self.assertEqual((m.zmm[2] >> 320) & 0xFFFFFFFFFFFFFFFF, T1[1])
            m = machine(mod, k={2: 0x02}, zmm={2: pack(T1), 17: pack(IDX), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 245, 66, 127, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFFFFFFFFFF, T1[0])
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFFFFFFFFFFFFFF, T2[1])
if __name__ == "__main__": unittest.main()
