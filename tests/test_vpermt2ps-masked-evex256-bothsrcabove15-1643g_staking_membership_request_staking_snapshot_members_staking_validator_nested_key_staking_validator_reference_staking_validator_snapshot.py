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
IDX = [0, 15, 8, 9, 7, 4294967288, 3, 12]
T1 = [2779054080, 2779058449, 2779062818, 2779067187, 2779071556, 2779075925, 2779080294, 2779084663]
T2 = [1515847680, 1515852049, 1515856418, 1515860787, 1515865156, 1515869525, 1515873894, 1515878263]
def model(idx, t1, t2, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            out.append((t2 if idx[lane] >> 3 & 1 else t1)[idx[lane] & 7])
        elif z: out.append(0)
        else: out.append(t1[lane])
    return pack(out)
class MaskedReg256BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 34, 127, 210], 2, ('x', 18), 274, 6), ([98, 178, 117, 162, 127, 210], 2, ('x', 18), 282, 6), ([98, 50, 5, 167, 127, 248], 15, ('x', 16), 511, 6), ([98, 146, 125, 33, 127, 199], 0, ('x', 31), 257, 6), ([98, 50, 53, 35, 127, 204], 9, ('x', 20), 403, 6), ([98, 18, 93, 165, 127, 197], 8, ('x', 29), 333, 6), ([98, 178, 29, 38, 127, 251], 7, ('x', 19), 454, 6), ([98, 178, 13, 36, 127, 221], 3, ('x', 21), 484, 6), ([98, 50, 101, 34, 127, 230], 12, ('x', 22), 306, 6), ([98, 178, 117, 33, 127, 201], 1, ('x', 17), 273, 6), ([98, 178, 125, 33, 127, 232], 5, ('x', 16), 257, 6), ([98, 18, 5, 39, 127, 215], 10, ('x', 31), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2ps", ("x", a), b, 8, cc, size))
                base = [98, 178, 117, 34, 127, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 162), (1, 242), (1, 186), (1, 182), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 119), (4, 126), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 153, 102, 1048831, 240]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(T1) | (0xFF << 256), 17: pack(IDX), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 117, 34, 127, 210]))
                    self.assertEqual(m.zmm[2], model(IDX, T1, T2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(IDX, T1, T2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(T1) | (0xFF << 256), 17: pack(IDX), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 117, 162, 127, 210]))
                    self.assertEqual(m.zmm[2], model(IDX, T1, T2, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(T1), 31: pack(IDX), 16: pack(T2)})
                m.step(dec(mod, [98, 50, 5, 167, 127, 248]))
                self.assertEqual(m.zmm[15], model(IDX, T1, T2, 0xFF, 1))
                m = machine(mod, k={1: 0xAA}, zmm={0: pack(T1), 16: pack(IDX), 31: pack(T2)})
                m.step(dec(mod, [98, 146, 125, 33, 127, 199]))
                self.assertEqual(m.zmm[0], model(IDX, T1, T2, 0xAA, 0))
                m = machine(mod, k={3: 0x55}, zmm={9: pack(T1), 25: pack(IDX), 20: pack(T2)})
                m.step(dec(mod, [98, 50, 53, 35, 127, 204]))
                self.assertEqual(m.zmm[9], model(IDX, T1, T2, 0x55, 0))
                m = machine(mod, k={1: 0xFF}, zmm={1: pack(T1), 17: pack(IDX)})
                m.step(dec(mod, [98, 178, 117, 33, 127, 201]))
                self.assertEqual(m.zmm[1], model(IDX, T1, IDX, 0xFF, 0))
    def test_anchors(self):
        for mod in MODULES:
            # Old dest is table1, vvvv is index:
            # lane0 idx0 -> T1[0], lane1 idx15 -> T2[7],
            # lane2 idx8 -> T2[0], lane3 idx9 -> T2[1].
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(T1), 17: pack(IDX), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 34, 127, 210]))
            got = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(8)]
            self.assertEqual(got, [T1[0], T2[7], T2[0], T2[1], T1[7], T2[0], T1[3], T2[4]])
            self.assertEqual(m.zmm[2], model(IDX, T1, T2, 0xFF, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(T1), 17: pack(IDX), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 34, 127, 210]))
            self.assertEqual(m.zmm[2], pack(T1))
            m = machine(mod, k={2: 0}, zmm={2: pack(T1), 17: pack(IDX), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 162, 127, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAA}, zmm={2: pack(T1), 17: pack(IDX), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 162, 127, 210]))
            self.assertEqual(m.zmm[2], model(IDX, T1, T2, 0xAA, 1))
if __name__ == "__main__": unittest.main()
