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
def pack_src(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
def pack_old(vals):
    out = ((1 << 256) - 1) << 256
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
SRC = [4660, 255, 65280, 43981, 0, 32769, 32639, 258, 48879, 51966, 3855, 61680, 21845, 43690, 39321, 26214, 8230, 4432, 57005, 45067, 4951, 9320, 32382, 59367, 171, 52480, 13330, 30806, 39612, 57072, 4369, 65535]
OLD = [160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191]
def model(src, old, mask, z):
    out = 0
    for lane in range(32):
        if mask >> lane & 1: lane_val = src[lane] & 0xFF
        elif z: lane_val = 0
        else: lane_val = old[lane] & 0xFF
        out |= lane_val << (8 * lane)
    return out
class MaskedReg512SrcAbove15DestYmm0To15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 126, 74, 48, 210], 2, ('x', 18), 2, 6), ([98, 226, 126, 202, 48, 210], 2, ('x', 18), 10, 6), ([98, 66, 126, 207, 48, 255], 15, ('x', 31), 15, 6), ([98, 226, 126, 73, 48, 192], 0, ('x', 16), 1, 6), ([98, 194, 126, 75, 48, 225], 9, ('x', 20), 3, 6), ([98, 66, 126, 205, 48, 232], 8, ('x', 29), 13, 6), ([98, 226, 126, 78, 48, 223], 7, ('x', 19), 6, 6), ([98, 226, 126, 76, 48, 235], 3, ('x', 21), 4, 6), ([98, 194, 126, 74, 48, 244], 12, ('x', 22), 2, 6), ([98, 226, 126, 73, 48, 201], 1, ('x', 17), 1, 6), ([98, 98, 126, 73, 48, 197], 5, ('x', 24), 1, 6), ([98, 194, 126, 79, 48, 194], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovwb", ("x", a), b, 32, cc, size))
                base = [98, 226, 126, 74, 48, 210]
                bad = []
                for idx, val in [(1, 162), (1, 242), (1, 225), (1, 227), (1, 224), (1, 230), (1, 234), (2, 254), (2, 122), (2, 125), (2, 127), (2, 124), (2, 110), (3, 72), (3, 90), (3, 10), (3, 42), (3, 106), (3, 66), (4, 47), (4, 49), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x3C3C3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_old(OLD), 18: pack_src(SRC)})
                    m.step(dec(mod, [98, 226, 126, 74, 48, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_old(OLD), 18: pack_src(SRC)})
                    m.step(dec(mod, [98, 226, 126, 202, 48, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 4294967295}, zmm={15: pack_old(OLD), 31: pack_src(SRC)})
                m.step(dec(mod, [98, 66, 126, 207, 48, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 4294967295, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack_old(OLD), 16: pack_src(SRC)})
                m.step(dec(mod, [98, 226, 126, 73, 48, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack_old(OLD), 20: pack_src(SRC)})
                m.step(dec(mod, [98, 194, 126, 75, 48, 225]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: 4294967295}, zmm={8: pack_old(OLD), 29: pack_src(SRC)})
                m.step(dec(mod, [98, 66, 126, 205, 48, 232]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 4294967295, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 4294967295}, zmm={2: pack_old(OLD), 18: pack_src(SRC)})
            m.step(dec(mod, [98, 226, 126, 74, 48, 210]))
            lanes = [(m.zmm[2] >> (8 * i)) & 0xFF for i in range(32)]
            self.assertEqual(lanes[0], 0x34)  # 0x1234 truncated
            self.assertEqual(lanes[1], 0xFF)  # 0x00FF
            self.assertEqual(lanes[2], 0x00)  # 0xFF00 high byte dropped
            self.assertEqual(lanes[3], 0xCD)  # 0xABCD
            self.assertEqual(lanes[5], 0x01)  # 0x8001
            self.assertEqual(lanes[31], 0xFF)  # 0xFFFF
            self.assertEqual(m.zmm[2] >> 256, 0)  # upper 256 zeroed
            self.assertEqual(m.zmm[2], model(SRC, OLD, 4294967295, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack_old(OLD), 18: pack_src(SRC)})
            m.step(dec(mod, [98, 226, 126, 74, 48, 210])); self.assertEqual(m.zmm[2], model(SRC, OLD, 0, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack_old(OLD), 18: pack_src(SRC)})
            m.step(dec(mod, [98, 226, 126, 202, 48, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 2147483648}, zmm={2: pack_old(OLD), 18: pack_src(SRC)})
            m.step(dec(mod, [98, 226, 126, 74, 48, 210]))
            self.assertEqual((m.zmm[2] >> 248) & 0xFF, 0xFF)
            self.assertEqual(m.zmm[2] & ((1 << 248) - 1), model(SRC, OLD, 0, 0) & ((1 << 248) - 1))
if __name__ == "__main__": unittest.main()
