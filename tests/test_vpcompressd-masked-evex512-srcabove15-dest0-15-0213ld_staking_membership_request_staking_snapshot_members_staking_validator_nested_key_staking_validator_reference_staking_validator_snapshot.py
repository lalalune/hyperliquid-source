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
SRC = [268435456, 554766609, 841097762, 1127428915, 1413760068, 1700091221, 1986422374, 2272753527, 2559084680, 2845415833, 3131746986, 3418078139, 3704409292, 3990740445, 4277071598, 268435455]
OLD = [2684354560, 2684354561, 2684354562, 2684354563, 2684354564, 2684354565, 2684354566, 2684354567, 2684354568, 2684354569, 2684354570, 2684354571, 2684354572, 2684354573, 2684354574, 2684354575]
def model(src, old, mask, z):
    selected = [src[lane] for lane in range(16) if mask >> lane & 1]
    out = []
    for lane in range(16):
        if lane < len(selected): out.append(selected[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15Dest0_15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 125, 74, 139, 202], 2, ('x', 17), 2, 6), ([98, 226, 125, 202, 139, 202], 2, ('x', 17), 10, 6), ([98, 66, 125, 207, 139, 255], 15, ('x', 31), 15, 6), ([98, 226, 125, 73, 139, 192], 0, ('x', 16), 1, 6), ([98, 194, 125, 75, 139, 225], 9, ('x', 20), 3, 6), ([98, 66, 125, 205, 139, 232], 8, ('x', 29), 13, 6), ([98, 226, 125, 78, 139, 223], 7, ('x', 19), 6, 6), ([98, 226, 125, 76, 139, 235], 3, ('x', 21), 4, 6), ([98, 194, 125, 74, 139, 244], 12, ('x', 22), 2, 6), ([98, 226, 125, 73, 139, 201], 1, ('x', 17), 1, 6), ([98, 98, 125, 73, 139, 197], 5, ('x', 24), 1, 6), ([98, 194, 125, 79, 139, 194], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcompressd", ("x", a), b, 4, cc, size))
                base = [98, 226, 125, 74, 139, 202]
                bad = []
                for idx, val in [(1, 162), (1, 242), (1, 225), (1, 227), (1, 234), (2, 253), (2, 117), (2, 124), (2, 126), (2, 127), (2, 121), (3, 10), (3, 42), (3, 106), (3, 90), (3, 66), (3, 72), (4, 138), (4, 140), (4, 0), (5, 138), (5, 74), (5, 10)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x1234]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 226, 125, 74, 139, 202]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 226, 125, 202, 139, 202]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 65535}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 66, 125, 207, 139, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 65535, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 226, 125, 73, 139, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 194, 125, 75, 139, 225]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 0x0F0F}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 66, 125, 205, 139, 232]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 0x0F0F, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 74, 139, 202])); self.assertEqual(m.zmm[2], pack(SRC))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 74, 139, 202])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 202, 139, 202])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 32768}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 74, 139, 202]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, SRC[15])
            self.assertEqual(m.zmm[2] >> 32, pack(OLD) >> 32)
            m = machine(mod, k={2: 32768}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 202, 139, 202]))
            self.assertEqual(m.zmm[2], SRC[15])
            m = machine(mod, k={2: 0x0005}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 74, 139, 202]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, SRC[0])
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, SRC[2])
            self.assertEqual(m.zmm[2] >> 64, pack(OLD) >> 64)
if __name__ == "__main__": unittest.main()
