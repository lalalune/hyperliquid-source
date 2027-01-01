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
OLD = [53248, 53249, 53250, 53251, 53252, 53253, 53254, 53255, 53256, 53257, 53258, 53259, 53260, 53261, 53262, 53263, 53264, 53265, 53266, 53267, 53268, 53269, 53270, 53271, 53272, 53273, 53274, 53275, 53276, 53277, 53278, 53279]
SRC = [4352, 4369, 4386, 4403, 4420, 4437, 4454, 4471, 4488, 4505, 4522, 4539, 4556, 4573, 4590, 4607, 4624, 4641, 4658, 4675, 4692, 4709, 4726, 4743, 4760, 4777, 4794, 4811, 4828, 4845, 4862, 4879]
def model(src, old, mask, z, imm8):
    out = []
    for lane in range(32):
        sel = (lane & ~7) | (imm8 >> (2 * (lane & 3)) & 3) if (lane & 7) < 4 else lane
        if mask >> lane & 1: out.append(src[sel])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 127, 74, 112, 209, 27], 2, ('x', 17), 434, 7), ([98, 177, 127, 202, 112, 209, 27], 2, ('x', 17), 442, 7), ([98, 17, 127, 207, 112, 255, 228], 15, ('x', 31), 3663, 7), ([98, 177, 127, 73, 112, 192, 0], 0, ('x', 16), 1, 7), ([98, 17, 127, 75, 112, 201, 255], 9, ('x', 25), 4083, 7), ([98, 17, 127, 205, 112, 197, 147], 8, ('x', 29), 2365, 7), ([98, 177, 127, 78, 112, 251, 78], 7, ('x', 19), 1254, 7), ([98, 177, 127, 76, 112, 221, 27], 3, ('x', 21), 436, 7), ([98, 49, 127, 74, 112, 230, 177], 12, ('x', 22), 2834, 7), ([98, 177, 127, 73, 112, 201, 39], 1, ('x', 17), 625, 7), ([98, 177, 127, 73, 112, 232, 27], 5, ('x', 16), 433, 7), ([98, 17, 127, 79, 112, 215, 228], 10, ('x', 31), 3655, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpshuflw", ("x", a), b, 8, cc, size))
                base = [98, 177, 127, 74, 112, 209, 27]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 161), (1, 241), (1, 185), (2, 255), (2, 123), (2, 119), (2, 124), (2, 125), (2, 126), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 111), (4, 113), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 65535, 1103806595071, 305419896]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 127, 74, 112, 209, 27]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0, 0x1B), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0, 0x1B) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 127, 202, 112, 209, 27]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1, 0x1B), hex(mask))
                m = machine(mod, k={7: 0xFFFFFFFF}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 17, 127, 207, 112, 255, 228]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 0xFFFFFFFF, 1, 0xE4))
                m = machine(mod, k={1: 0xFF00FF00}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 177, 127, 73, 112, 192, 0]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0xFF00FF00, 0, 0x00))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack(OLD), 25: pack(SRC)})
                m.step(dec(mod, [98, 17, 127, 75, 112, 201, 255]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAAAAAAAA, 0, 0xFF))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 127, 74, 112, 209, 27]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 127, 202, 112, 209, 27]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xFFFFFFFF}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 127, 74, 112, 209, 27]))
            self.assertEqual(m.zmm[2], model(SRC, OLD, 0xFFFFFFFF, 0, 0x1B))
            # imm8 0x1B reverses low words in each 128-bit lane, high words copied
            self.assertEqual(m.zmm[2] & 0xFFFF, SRC[3])
            self.assertEqual((m.zmm[2] >> 48) & 0xFFFF, SRC[0])
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFF, SRC[4])
            self.assertEqual((m.zmm[2] >> 112) & 0xFFFF, SRC[7])
            self.assertEqual((m.zmm[2] >> 128) & 0xFFFF, SRC[11])
            m = machine(mod, k={2: 0x0001}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 127, 74, 112, 209, 27]))
            self.assertEqual(m.zmm[2] & 0xFFFF, SRC[3])
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, OLD[1])
if __name__ == "__main__": unittest.main()
