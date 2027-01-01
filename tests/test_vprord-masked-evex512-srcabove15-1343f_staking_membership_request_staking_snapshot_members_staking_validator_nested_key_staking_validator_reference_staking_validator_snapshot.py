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
SRC = [19088743, 2309737967, 2863311530, 1431655765, 4278255360, 252645135, 2147483649, 3735928559, 286331153, 572662306, 858993459, 1145324612, 1717986918, 2004318071, 2290649224, 2576980377]
OLD = [19088743, 4041331395, 324508639, 610839776, 4294901760, 65535, 2779096485, 1515870810, 305419896, 2427178479, 253635900, 1264216440, 2275849668, 3554865408, 4278233685, 16733610]
def rotr(v, c):
    c &= 31
    return ((v >> c) | (v << ((-c) & 31))) & 0xFFFFFFFF if c else v
def model(src, old, mask, z, imm):
    return pack([rotr(src[i], imm) if mask >> i & 1 else (0 if z else old[i]) for i in range(16)])
class MaskedReg512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 74, 114, 193, 5], 1, ('x', 17), 82, 7), ([98, 177, 117, 202, 114, 193, 37], 1, ('x', 17), 602, 7), ([98, 177, 125, 73, 114, 192, 0], 0, ('x', 16), 1, 7), ([98, 145, 5, 207, 114, 199, 31], 15, ('x', 31), 511, 7), ([98, 177, 53, 75, 114, 196, 13], 9, ('x', 20), 211, 7), ([98, 145, 61, 205, 114, 197, 7], 8, ('x', 29), 125, 7), ([98, 177, 69, 78, 114, 195, 32], 7, ('x', 19), 518, 7), ([98, 177, 101, 204, 114, 197, 17], 3, ('x', 21), 284, 7), ([98, 177, 29, 74, 114, 198, 9], 12, ('x', 22), 146, 7), ([98, 145, 109, 73, 114, 192, 255], 2, ('x', 24), 4081, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vprord", ("x", a), b, 64, cc, size))
                base = [98, 177, 117, 74, 114, 193, 5]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 49), (1, 161), (1, 181), (1, 185), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 113), (4, 115), (4, 0), (4, 255), (5, 1), (5, 65), (5, 129), (5, 201), (5, 209), (5, 249)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 15420, 131071, 131071]:
                    m = machine(mod, k={2: mask}, zmm={1: pack(OLD) | (0xFF << 512), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 117, 74, 114, 193, 5]))
                    self.assertEqual(m.zmm[1], model(SRC, OLD, mask, 0, 5), hex(mask))
                    self.assertEqual(m.xmm[1], model(SRC, OLD, mask, 0, 5) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={1: pack(OLD) | (0xFF << 512), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 117, 202, 114, 193, 37]))
                    self.assertEqual(m.zmm[1], model(SRC, OLD, mask, 1, 37), hex(mask))
                for imm in (0, 1, 5, 13, 31, 32, 37, 63, 64, 255):
                    raw = list([98, 177, 117, 74, 114, 193, 5]); raw[6] = imm
                    m = machine(mod, k={2: 0xFFFF}, zmm={1: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[1], model(SRC, OLD, 0xFFFF, 0, imm), imm)
                m = machine(mod, k={7: 0xF0F0}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 145, 5, 207, 114, 199, 31]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 0xF0F0, 1, 31))
                m = machine(mod, k={1: 0x0FF0}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 177, 125, 73, 114, 192, 0]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x0FF0, 0, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 177, 53, 75, 114, 196, 13]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAAAA, 0, 13))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={1: pack(OLD), 17: pack([0x80000001] * 16)})
            raw = list([98, 177, 117, 74, 114, 193, 5]); raw[6] = 1
            m.step(dec(mod, raw))
            self.assertEqual(m.zmm[1], pack([0xC0000000] * 16))
            raw[6] = 32
            m = machine(mod, k={2: 0xFF00}, zmm={1: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, raw))
            self.assertEqual(m.zmm[1], pack(OLD[:8] + SRC[8:]))
if __name__ == "__main__": unittest.main()
