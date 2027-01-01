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
SRC = [2147483648, 4294967295, 0, 2147483647, 4294967294, 5, 2147483649, 305419896, 3989547400, 1, 4294967196, 100, 2147483648, 2147483647, 4294967295, 42]
OLD = [2684354560, 2684354561, 2684354562, 2684354563, 2684354564, 2684354565, 2684354566, 2684354567, 2684354568, 2684354569, 2684354570, 2684354571, 2684354572, 2684354573, 2684354574, 2684354575]
def model(src, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            v = src[lane] - (1 << 32) if src[lane] & 0x80000000 else src[lane]
            out.append(abs(v) & 0xFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 125, 74, 30, 209], 2, ('x', 17), 2, 6), ([98, 178, 125, 202, 30, 209], 2, ('x', 17), 10, 6), ([98, 18, 125, 207, 30, 255], 15, ('x', 31), 15, 6), ([98, 178, 125, 73, 30, 192], 0, ('x', 16), 1, 6), ([98, 18, 125, 75, 30, 205], 9, ('x', 29), 3, 6), ([98, 50, 125, 205, 30, 196], 8, ('x', 20), 13, 6), ([98, 146, 125, 78, 30, 252], 7, ('x', 28), 6, 6), ([98, 146, 125, 76, 30, 222], 3, ('x', 30), 4, 6), ([98, 50, 125, 74, 30, 227], 12, ('x', 19), 2, 6), ([98, 178, 125, 73, 30, 201], 1, ('x', 17), 1, 6), ([98, 146, 125, 73, 30, 232], 5, ('x', 24), 1, 6), ([98, 18, 125, 79, 30, 215], 10, ('x', 31), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpabsd", ("x", a), b, 32, cc, size))
                base = [98, 178, 125, 74, 30, 209]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 253), (2, 121), (2, 124), (2, 126), (2, 127), (2, 117), (2, 109), (2, 93), (2, 61), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 29), (4, 31), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 255, 65280, 4660]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 178, 125, 74, 30, 209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 178, 125, 202, 30, 209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: (1<<16)-1}, zmm={31: pack(SRC)})
                m.step(dec(mod, [98, 18, 125, 207, 30, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, (1<<16)-1, 1))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack(SRC)})
                m.step(dec(mod, [98, 178, 125, 73, 30, 192]))
                self.assertEqual(m.zmm[0], model(SRC, [0] * 16, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={29: pack(SRC)})
                m.step(dec(mod, [98, 18, 125, 75, 30, 205]))
                self.assertEqual(m.zmm[9], model(SRC, [0] * 16, 0xAAAA, 0))
                m = machine(mod, k={5: (1<<16)-1}, zmm={20: pack(SRC)})
                m.step(dec(mod, [98, 50, 125, 205, 30, 196]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, (1<<16)-1, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: (1<<16)-1}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 74, 30, 209]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, 0x80000000)
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, 1)
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFFFFFF, 0)
            self.assertEqual((m.zmm[2] >> 96) & 0xFFFFFFFF, 0x7FFFFFFF)
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, 42)
            self.assertEqual(m.zmm[2], model(SRC, OLD, (1<<16)-1, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 74, 30, 209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 202, 30, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1<<15}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 74, 30, 209]))
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, 42)
            self.assertEqual(m.zmm[2] & ((1<<480)-1), pack(OLD) & ((1<<480)-1))
if __name__ == "__main__": unittest.main()
