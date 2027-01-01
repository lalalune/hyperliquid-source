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
IDX = [2, 7, 4, 4294967289]
T1 = [2779054080, 2779058449, 2779062818, 2779067187]
T2 = [1515847680, 1515852049, 1515856418, 1515860787]
def model(idx, t1, t2, mask, z):
    out = []
    for lane in range(4):
        if mask >> lane & 1:
            out.append((t2 if idx[lane] >> 2 & 1 else t1)[idx[lane] & 3])
        elif z: out.append(0)
        else: out.append(t1[lane])
    return pack(out)
class MaskedReg128BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 2, 127, 210], 2, ('x', 18), 274, 6), ([98, 178, 117, 130, 127, 210], 2, ('x', 18), 282, 6), ([98, 50, 5, 135, 127, 248], 15, ('x', 16), 511, 6), ([98, 146, 125, 1, 127, 199], 0, ('x', 31), 257, 6), ([98, 50, 53, 3, 127, 204], 9, ('x', 20), 403, 6), ([98, 18, 93, 133, 127, 197], 8, ('x', 29), 333, 6), ([98, 178, 29, 6, 127, 251], 7, ('x', 19), 454, 6), ([98, 178, 13, 4, 127, 221], 3, ('x', 21), 484, 6), ([98, 50, 101, 2, 127, 230], 12, ('x', 22), 306, 6), ([98, 178, 117, 1, 127, 201], 1, ('x', 17), 273, 6), ([98, 178, 125, 1, 127, 232], 5, ('x', 16), 257, 6), ([98, 18, 5, 7, 127, 215], 10, ('x', 31), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2ps", ("x", a), b, 4, cc, size))
                base = [98, 178, 117, 2, 127, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 162), (1, 242), (1, 186), (1, 182), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 34), (3, 66), (3, 98), (3, 0), (3, 18), (3, 10), (4, 119), (4, 126), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 15, 10, 5, 9, 6, 79, 3]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(T1) | (0xFF << 128), 17: pack(IDX), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 117, 2, 127, 210]))
                    self.assertEqual(m.zmm[2], model(IDX, T1, T2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(IDX, T1, T2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(T1) | (0xFF << 128), 17: pack(IDX), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 117, 130, 127, 210]))
                    self.assertEqual(m.zmm[2], model(IDX, T1, T2, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xF}, zmm={15: pack(T1), 31: pack(IDX), 16: pack(T2)})
                m.step(dec(mod, [98, 50, 5, 135, 127, 248]))
                self.assertEqual(m.zmm[15], model(IDX, T1, T2, 0xF, 1))
                m = machine(mod, k={1: 0xA}, zmm={0: pack(T1), 16: pack(IDX), 31: pack(T2)})
                m.step(dec(mod, [98, 146, 125, 1, 127, 199]))
                self.assertEqual(m.zmm[0], model(IDX, T1, T2, 0xA, 0))
                m = machine(mod, k={3: 0x5}, zmm={9: pack(T1), 25: pack(IDX), 20: pack(T2)})
                m.step(dec(mod, [98, 50, 53, 3, 127, 204]))
                self.assertEqual(m.zmm[9], model(IDX, T1, T2, 0x5, 0))
                m = machine(mod, k={1: 0xF}, zmm={1: pack(T1), 17: pack(IDX)})
                m.step(dec(mod, [98, 178, 117, 1, 127, 201]))
                self.assertEqual(m.zmm[1], model(IDX, T1, IDX, 0xF, 0))
    def test_anchors(self):
        for mod in MODULES:
            # Old dest is table1, vvvv is index:
            # lane0 idx2 -> T1[2], lane1 idx7 -> T2[3],
            # lane2 idx4 -> T2[0], lane3 idx..F9 -> T1[1].
            m = machine(mod, k={2: 0xF}, zmm={2: pack(T1), 17: pack(IDX), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 2, 127, 210]))
            got = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(4)]
            self.assertEqual(got, [T1[2], T2[3], T2[0], T1[1]])
            self.assertEqual(m.zmm[2], model(IDX, T1, T2, 0xF, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(T1), 17: pack(IDX), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 2, 127, 210]))
            self.assertEqual(m.zmm[2], pack(T1))
            m = machine(mod, k={2: 0}, zmm={2: pack(T1), 17: pack(IDX), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 130, 127, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xA}, zmm={2: pack(T1), 17: pack(IDX), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 130, 127, 210]))
            self.assertEqual(m.zmm[2], model(IDX, T1, T2, 0xA, 1))
if __name__ == "__main__": unittest.main()
