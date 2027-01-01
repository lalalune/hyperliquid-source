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
OLD = [0, 1, 15, 16, 17, 31, 32, 47, 63, 4294967280, 5, 21, 10, 26, 305419896, 7]
T1 = [2779054080, 2779058449, 2779062818, 2779067187, 2779071556, 2779075925, 2779080294, 2779084663, 2779089032, 2779093401, 2779097770, 2779102139, 2779106508, 2779110877, 2779115246, 2779119615]
T2 = [1515978750, 1515970012, 1515961274, 1515952536, 1515943798, 1515935060, 1515926322, 1515917584, 1515908846, 1515900108, 1515891370, 1515882632, 1515873894, 1515865156, 1515856418, 1515847680]
def model(idx, t1, t2, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            out.append((t2 if idx[lane] >> 4 & 1 else t1)[idx[lane] & 0xF])
        elif z: out.append(0)
        else: out.append(idx[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 66, 119, 210], 2, ('x', 18), 274, 6), ([98, 178, 117, 194, 119, 210], 2, ('x', 18), 282, 6), ([98, 50, 5, 199, 119, 248], 15, ('x', 16), 511, 6), ([98, 146, 125, 65, 119, 199], 0, ('x', 31), 257, 6), ([98, 50, 53, 67, 119, 204], 9, ('x', 20), 403, 6), ([98, 18, 93, 197, 119, 197], 8, ('x', 29), 333, 6), ([98, 178, 29, 70, 119, 251], 7, ('x', 19), 454, 6), ([98, 178, 13, 68, 119, 221], 3, ('x', 21), 484, 6), ([98, 50, 101, 66, 119, 230], 12, ('x', 22), 306, 6), ([98, 178, 117, 65, 119, 201], 1, ('x', 17), 273, 6), ([98, 178, 125, 65, 119, 232], 5, ('x', 16), 257, 6), ([98, 18, 5, 71, 119, 215], 10, ('x', 31), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermi2ps", ("x", a), b, 8, cc, size))
                base = [98, 178, 117, 66, 119, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 162), (1, 242), (1, 186), (1, 182), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 118), (4, 127), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 255, 1114111, 48879]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(T1), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 117, 66, 119, 210]))
                    self.assertEqual(m.zmm[2], model(OLD, T1, T2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(OLD, T1, T2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(T1), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 117, 194, 119, 210]))
                    self.assertEqual(m.zmm[2], model(OLD, T1, T2, mask, 1), hex(mask))
                m = machine(mod, k={7: (1 << 16) - 1}, zmm={15: pack(OLD), 31: pack(T1), 16: pack(T2)})
                m.step(dec(mod, [98, 50, 5, 199, 119, 248]))
                self.assertEqual(m.zmm[15], model(OLD, T1, T2, (1 << 16) - 1, 1))
                m = machine(mod, k={1: 0xFF00}, zmm={0: pack(OLD), 16: pack(T1), 31: pack(T2)})
                m.step(dec(mod, [98, 146, 125, 65, 119, 199]))
                self.assertEqual(m.zmm[0], model(OLD, T1, T2, 0xFF00, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 25: pack(T1), 20: pack(T2)})
                m.step(dec(mod, [98, 50, 53, 67, 119, 204]))
                self.assertEqual(m.zmm[9], model(OLD, T1, T2, 0xAAAA, 0))
                m = machine(mod, k={1: (1 << 16) - 1}, zmm={1: pack(OLD), 17: pack(T1)})
                m.step(dec(mod, [98, 178, 117, 65, 119, 201]))
                self.assertEqual(m.zmm[1], model(OLD, T1, T1, (1 << 16) - 1, 0))
    def test_anchors(self):
        for mod in MODULES:
            # Index read from old dest before write:
            # lane0 idx0 -> T1[0], lane3 idx16 -> T2[0],
            # lane5 idx31 -> T2[15], lane2 idx15 -> T1[15].
            m = machine(mod, k={2: (1 << 16) - 1}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 66, 119, 210]))
            got = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual((got[0], got[2], got[3], got[5]), (T1[0], T1[15], T2[0], T2[15]))
            self.assertEqual(m.zmm[2], model(OLD, T1, T2, (1 << 16) - 1, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 66, 119, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 194, 119, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 194, 119, 210]))
            self.assertEqual(m.zmm[2], model(OLD, T1, T2, 0xAAAA, 1))
if __name__ == "__main__": unittest.main()
