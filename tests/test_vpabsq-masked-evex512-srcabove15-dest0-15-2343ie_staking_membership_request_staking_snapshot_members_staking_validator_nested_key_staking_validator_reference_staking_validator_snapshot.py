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
SRC = [9223372036854775808, 18446744073709551615, 5, 18446744073709551611, 0, 9223372036854775807, 18446744073709539271, 987654321]
OLD = [1229782938247303441, 2459565876494606882, 3689348814741910323, 4919131752989213764, 6148914691236517205, 7378697629483820646, 8608480567731124087, 9838263505978427528]
def model(src, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            v = src[lane]
            out.append((-v) & 0xFFFFFFFFFFFFFFFF if v >> 63 else v)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 253, 74, 31, 209], 2, ('x', 17), 2, 6), ([98, 178, 253, 202, 31, 209], 2, ('x', 17), 10, 6), ([98, 18, 253, 207, 31, 255], 15, ('x', 31), 15, 6), ([98, 178, 253, 73, 31, 192], 0, ('x', 16), 1, 6), ([98, 18, 253, 75, 31, 205], 9, ('x', 29), 3, 6), ([98, 50, 253, 205, 31, 196], 8, ('x', 20), 13, 6), ([98, 146, 253, 78, 31, 252], 7, ('x', 28), 6, 6), ([98, 146, 253, 76, 31, 222], 3, ('x', 30), 4, 6), ([98, 50, 253, 74, 31, 227], 12, ('x', 19), 2, 6), ([98, 178, 253, 73, 31, 201], 1, ('x', 17), 1, 6), ([98, 146, 253, 73, 31, 232], 5, ('x', 24), 1, 6), ([98, 18, 253, 79, 31, 215], 10, ('x', 31), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpabsq", ("x", a), b, 64, cc, size))
                base = [98, 178, 253, 74, 31, 209]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 125), (2, 249), (2, 252), (2, 254), (2, 255), (2, 189), (2, 221), (2, 237), (2, 245), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 30), (4, 32), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 15, 240, 60]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 178, 253, 74, 31, 209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 178, 253, 202, 31, 209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={31: pack(SRC)})
                m.step(dec(mod, [98, 18, 253, 207, 31, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 0xFF, 1))
                m = machine(mod, k={1: 0x55}, zmm={16: pack(SRC)})
                m.step(dec(mod, [98, 178, 253, 73, 31, 192]))
                self.assertEqual(m.zmm[0], model(SRC, [0] * 8, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={29: pack(SRC)})
                m.step(dec(mod, [98, 18, 253, 75, 31, 205]))
                self.assertEqual(m.zmm[9], model(SRC, [0] * 8, 0xAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={20: pack(SRC)})
                m.step(dec(mod, [98, 50, 253, 205, 31, 196]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 0xFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAA}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 74, 31, 209]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFFFFFFFFFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFFFFFFFFFFFFFF, 1)
            self.assertEqual((m.zmm[2] >> 128) & 0xFFFFFFFFFFFFFFFF, OLD[2])
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 74, 31, 209]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFFFFFFFFFF, 0x8000000000000000)
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFFFFFFFFFFFFFF, 1)
            self.assertEqual((m.zmm[2] >> 192) & 0xFFFFFFFFFFFFFFFF, 5)
            self.assertEqual((m.zmm[2] >> 448) & 0xFFFFFFFFFFFFFFFF, 987654321)
            self.assertEqual(m.zmm[2], model(SRC, OLD, 0xFF, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 74, 31, 209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 202, 31, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x80}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 74, 31, 209]))
            self.assertEqual((m.zmm[2] >> 448) & 0xFFFFFFFFFFFFFFFF, 987654321)
            self.assertEqual(m.zmm[2] & ((1<<448)-1), pack(OLD) & ((1<<448)-1))
if __name__ == "__main__": unittest.main()
