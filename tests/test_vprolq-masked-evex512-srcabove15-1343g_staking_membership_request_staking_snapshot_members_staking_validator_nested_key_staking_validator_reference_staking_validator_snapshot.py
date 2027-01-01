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
BITS = 64; LANES = 8; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
SRC = [81985529216486895, 9223372036854775809, 12297829382473034410, 6148914691236517205, 18374966859414961920, 1085102592571150095, 16045690984503098046, 1]
OLD = [1229782938533634594, 3689348815028241476, 6148914691522848358, 8608480568017455240, 11068046444512062122, 13527612321006669004, 15987178197501275886, 18446744069414584320]
def rol(v, c):
    c &= 63
    return v if c == 0 else ((v << c) | (v >> (64 - c))) & LMASK
def model(src, old, mask, z, imm):
    return pack([rol(src[i], imm) if mask >> i & 1 else (0 if z else old[i]) for i in range(LANES)])
class MaskedReg512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 245, 74, 114, 201, 5], 1, ('x', 17), 82, 7), ([98, 177, 245, 202, 114, 201, 5], 1, ('x', 17), 90, 7), ([98, 177, 133, 207, 114, 200, 0], 15, ('x', 16), 15, 7), ([98, 145, 253, 73, 114, 207, 63], 0, ('x', 31), 1009, 7), ([98, 177, 181, 75, 114, 204, 13], 9, ('x', 20), 211, 7), ([98, 145, 189, 205, 114, 205, 64], 8, ('x', 29), 1037, 7), ([98, 177, 197, 78, 114, 203, 1], 7, ('x', 19), 22, 7), ([98, 177, 229, 76, 114, 205, 32], 3, ('x', 21), 516, 7), ([98, 177, 157, 74, 114, 206, 255], 12, ('x', 22), 4082, 7), ([98, 177, 237, 74, 114, 202, 7], 2, ('x', 18), 114, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vprolq", ("x", a), b, 64, cc, size))
                base = [98, 177, 245, 74, 114, 201, 5]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 49), (1, 161), (1, 185), (1, 181), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 113), (4, 115), (4, 141), (4, 0), (5, 193), (5, 209), (5, 217), (5, 249), (5, 9), (5, 73), (5, 137)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 511]:
                    m = machine(mod, k={2: mask}, zmm={1: pack(OLD) | (0xFF << 512), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 245, 74, 114, 201, 5]))
                    self.assertEqual(m.zmm[1], model(SRC, OLD, mask, 0, 5), hex(mask))
                    self.assertEqual(m.xmm[1], model(SRC, OLD, mask, 0, 5) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={1: pack(OLD) | (0xFF << 512), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 245, 202, 114, 201, 5]))
                    self.assertEqual(m.zmm[1], model(SRC, OLD, mask, 1, 5), hex(mask))
                for imm in (0, 1, 5, 7, 13, 31, 32, 63, 64, 65, 127, 128, 255):
                    raw = list([98, 177, 245, 74, 114, 201, 5]); raw[6] = imm
                    m = machine(mod, k={2: 0xFF}, zmm={1: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[1], model(SRC, OLD, 0xFF, 0, imm), hex(imm))
                m = machine(mod, k={7: 0xF0}, zmm={15: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 177, 133, 207, 114, 200, 0]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 0xF0, 1, 0))
                m = machine(mod, k={1: 0x0F}, zmm={0: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 145, 253, 73, 114, 207, 63]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x0F, 0, 63))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 177, 181, 75, 114, 204, 13]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAA, 0, 13))
                m = machine(mod, k={5: 0xFF}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 145, 189, 205, 114, 205, 64]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 0xFF, 1, 64))
    def test_anchors(self):
        for mod in MODULES:
            # imm8 0 and 64 (count masked to 6 bits) are identity on masked lanes
            for imm in (0, 64, 128):
                raw = list([98, 177, 245, 74, 114, 201, 5]); raw[6] = imm
                m = machine(mod, k={2: 0xFF}, zmm={1: pack(OLD), 17: pack(SRC)})
                m.step(dec(mod, raw))
                self.assertEqual(m.zmm[1], pack(SRC), hex(imm))
            # rotate left by 1: top bit wraps to bit 0
            raw = list([98, 177, 245, 74, 114, 201, 5]); raw[6] = 1
            m = machine(mod, k={2: 0xFF}, zmm={1: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, raw))
            self.assertEqual(m.zmm[1] >> 64 & LMASK, 0x0000000000000003)
            self.assertEqual(m.zmm[1] & LMASK, 0x02468ACF13579BDE)
            # rotate left by 63 equals rotate right by 1; imm8 255 masks to 63
            for imm in (63, 255):
                raw = list([98, 177, 245, 74, 114, 201, 5]); raw[6] = imm
                m = machine(mod, k={2: 0xFF}, zmm={1: pack(OLD), 17: pack(SRC)})
                m.step(dec(mod, raw))
                self.assertEqual(m.zmm[1], pack([((v >> 1) | (v << 63)) & LMASK for v in SRC]), hex(imm))
            # merging keeps old lanes where mask clear; zeroing clears them
            m = machine(mod, k={2: 0xF0}, zmm={1: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 245, 74, 114, 201, 5]))
            self.assertEqual(m.zmm[1], model(SRC, OLD, 0xF0, 0, 5))
            m = machine(mod, k={2: 0xF0}, zmm={1: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 245, 202, 114, 201, 5]))
            self.assertEqual(m.zmm[1] & ((1 << 256) - 1), 0)
if __name__ == "__main__": unittest.main()
