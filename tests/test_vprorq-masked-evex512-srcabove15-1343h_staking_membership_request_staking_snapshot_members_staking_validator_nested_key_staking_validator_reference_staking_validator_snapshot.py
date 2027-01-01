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
SRC = [9223372036854775809, 1311768467463790320, 16045690984503098046, 1, 18446744073709551615, 81985529216486895, 11936128517019425370, 9223372036854775808]
OLD = [12682136550675316736, 12682136550675316737, 12682136550675316738, 12682136550675316739, 12682136550675316740, 12682136550675316741, 12682136550675316742, 12682136550675316743]
def ror(v, c):
    c &= 63
    return v if c == 0 else ((v >> c) | (v << (64 - c))) & 0xFFFFFFFFFFFFFFFF
def model(src, old, mask, z, imm):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(ror(src[lane], imm))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 237, 74, 114, 193, 9], 2, ('x', 17), 146, 7), ([98, 177, 237, 202, 114, 193, 63], 2, ('x', 17), 1018, 7), ([98, 177, 133, 207, 114, 192, 0], 15, ('x', 16), 15, 7), ([98, 145, 253, 73, 114, 199, 1], 0, ('x', 31), 17, 7), ([98, 177, 181, 75, 114, 196, 64], 9, ('x', 20), 1027, 7), ([98, 145, 189, 205, 114, 197, 255], 8, ('x', 29), 4093, 7), ([98, 177, 197, 78, 114, 195, 32], 7, ('x', 19), 518, 7), ([98, 177, 229, 76, 114, 197, 17], 3, ('x', 21), 276, 7), ([98, 177, 157, 74, 114, 198, 65], 12, ('x', 22), 1042, 7), ([98, 177, 245, 73, 114, 193, 8], 1, ('x', 17), 129, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vprorq", ("x", a), b, 64, cc, size))
                base = [98, 177, 237, 74, 114, 193, 9]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 49), (1, 161), (1, 241), (1, 185), (1, 181), (2, 109), (2, 233), (2, 236), (2, 238), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 113), (4, 115), (4, 20), (4, 0), (5, 201), (5, 209), (5, 249), (5, 1), (5, 65), (5, 129)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 511]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 237, 74, 114, 193, 9]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0, 9), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0, 9) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 237, 202, 114, 193, 63]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1, 63), hex(mask))
                for imm in (0, 1, 8, 9, 17, 31, 32, 63, 64, 65, 127, 128, 255):
                    raw = list([98, 177, 237, 74, 114, 193, 9]); raw[6] = imm
                    m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, 0xFF, 0, imm), hex(imm))
                m = machine(mod, k={7: 0xF0}, zmm={15: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 177, 133, 207, 114, 192, 0]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 0xF0, 1, 0))
                m = machine(mod, k={1: 0x0F}, zmm={0: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 145, 253, 73, 114, 199, 1]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x0F, 0, 1))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 177, 181, 75, 114, 196, 64]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAA, 0, 64))
    def test_anchors(self):
        for mod in MODULES:
            # rotate right by 1: 0x8000...01 -> 0xC000...00
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(SRC)})
            raw = list([98, 177, 237, 74, 114, 193, 9]); raw[6] = 1
            m.step(dec(mod, raw))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFFFFFFFFFF, 0xC000000000000000)
            # count 64 masks to 0: source unchanged in masked lanes
            m = machine(mod, k={2: 0xF0}, zmm={2: pack(OLD), 17: pack(SRC)})
            raw = list([98, 177, 237, 74, 114, 193, 9]); raw[6] = 64
            m.step(dec(mod, raw))
            self.assertEqual(m.zmm[2], pack(OLD[:4] + SRC[4:]))
            # count 63 is rotate left by 1
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(SRC)})
            raw = list([98, 177, 237, 74, 114, 193, 9]); raw[6] = 63
            m.step(dec(mod, raw))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFFFFFFFFFF, 0x0000000000000003)
if __name__ == "__main__": unittest.main()
