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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
IDX = [0, 7, 18446744073709551612, 5]
T1 = [11935946387415367680, 11935965152413815057, 11935983917412262434, 11936002682410709811]
T2 = [6510516211317473280, 6510534976315920657, 6510553741314368034, 6510572506312815411]
def model(idx, t1, t2, mask, z):
    out = []
    for lane in range(4):
        if mask >> lane & 1:
            out.append((t2 if idx[lane] >> 2 & 1 else t1)[idx[lane] & 3])
        elif z: out.append(0)
        else: out.append(t1[lane])
    return pack(out)
class MaskedReg256BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 34, 127, 210], 2, ('x', 18), 274, 6), ([98, 178, 245, 162, 127, 210], 2, ('x', 18), 282, 6), ([98, 50, 133, 167, 127, 248], 15, ('x', 16), 511, 6), ([98, 146, 253, 33, 127, 199], 0, ('x', 31), 257, 6), ([98, 50, 181, 35, 127, 204], 9, ('x', 20), 403, 6), ([98, 18, 221, 165, 127, 197], 8, ('x', 29), 333, 6), ([98, 178, 157, 38, 127, 251], 7, ('x', 19), 454, 6), ([98, 178, 141, 36, 127, 221], 3, ('x', 21), 484, 6), ([98, 50, 229, 34, 127, 230], 12, ('x', 22), 306, 6), ([98, 178, 245, 33, 127, 201], 1, ('x', 17), 273, 6), ([98, 178, 253, 33, 127, 232], 5, ('x', 16), 257, 6), ([98, 18, 133, 39, 127, 215], 10, ('x', 31), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2pd", ("x", a), b, 4, cc, size))
                base = [98, 178, 245, 34, 127, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 162), (1, 242), (1, 186), (1, 182), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 119), (4, 126), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 15, 10, 5, 9, 6, 1048591, 12]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(T1) | (0xFF << 256), 17: pack(IDX), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 245, 34, 127, 210]))
                    self.assertEqual(m.zmm[2], model(IDX, T1, T2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(IDX, T1, T2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(T1) | (0xFF << 256), 17: pack(IDX), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 245, 162, 127, 210]))
                    self.assertEqual(m.zmm[2], model(IDX, T1, T2, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xF}, zmm={15: pack(T1), 31: pack(IDX), 16: pack(T2)})
                m.step(dec(mod, [98, 50, 133, 167, 127, 248]))
                self.assertEqual(m.zmm[15], model(IDX, T1, T2, 0xF, 1))
                m = machine(mod, k={1: 0xA}, zmm={0: pack(T1), 16: pack(IDX), 31: pack(T2)})
                m.step(dec(mod, [98, 146, 253, 33, 127, 199]))
                self.assertEqual(m.zmm[0], model(IDX, T1, T2, 0xA, 0))
                m = machine(mod, k={3: 0x5}, zmm={9: pack(T1), 25: pack(IDX), 20: pack(T2)})
                m.step(dec(mod, [98, 50, 181, 35, 127, 204]))
                self.assertEqual(m.zmm[9], model(IDX, T1, T2, 0x5, 0))
                m = machine(mod, k={1: 0xF}, zmm={1: pack(T1), 17: pack(IDX)})
                m.step(dec(mod, [98, 178, 245, 33, 127, 201]))
                self.assertEqual(m.zmm[1], model(IDX, T1, IDX, 0xF, 0))
    def test_anchors(self):
        for mod in MODULES:
            # Old dest is table1, vvvv is index:
            # lane0 idx0 -> T1[0], lane1 idx7 -> T2[3],
            # lane2 idx..4 -> T2[0], lane3 idx5 -> T2[1].
            m = machine(mod, k={2: 0xF}, zmm={2: pack(T1), 17: pack(IDX), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 245, 34, 127, 210]))
            got = [(m.zmm[2] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(4)]
            self.assertEqual(got, [T1[0], T2[3], T2[0], T2[1]])
            self.assertEqual(m.zmm[2], model(IDX, T1, T2, 0xF, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(T1), 17: pack(IDX), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 245, 34, 127, 210]))
            self.assertEqual(m.zmm[2], pack(T1))
            m = machine(mod, k={2: 0}, zmm={2: pack(T1), 17: pack(IDX), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 245, 162, 127, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xA}, zmm={2: pack(T1), 17: pack(IDX), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 245, 162, 127, 210]))
            self.assertEqual(m.zmm[2], model(IDX, T1, T2, 0xA, 1))
if __name__ == "__main__": unittest.main()
