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
OLD = [32768, 33025, 33282, 33539, 33796, 34053, 34310, 34567, 34824, 35081, 35338, 35595, 35852, 36109, 36366, 36623]
SRC = [4096, 4353, 4610, 4867, 5124, 5381, 5638, 5895, 6152, 6409, 6666, 6923, 7180, 7437, 7694, 7951]
def model(src, old, imm, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            sel = ((lane & 8) | 4 | ((imm >> (2 * (lane & 3))) & 3)) if lane & 4 else lane
            out.append(src[sel])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg256SrcAbove15Imm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 126, 42, 112, 209, 27], 2, ('x', 17), 434, 7), ([98, 177, 126, 170, 112, 209, 27], 2, ('x', 17), 442, 7), ([98, 17, 126, 175, 112, 255, 255], 15, ('x', 31), 4095, 7), ([98, 177, 126, 41, 112, 192, 0], 0, ('x', 16), 1, 7), ([98, 17, 126, 43, 112, 205, 39], 9, ('x', 29), 627, 7), ([98, 17, 126, 173, 112, 197, 147], 8, ('x', 29), 2365, 7), ([98, 177, 126, 46, 112, 251, 228], 7, ('x', 19), 3654, 7), ([98, 177, 126, 44, 112, 221, 78], 3, ('x', 21), 1252, 7), ([98, 49, 126, 42, 112, 230, 57], 12, ('x', 22), 914, 7), ([98, 177, 126, 41, 112, 201, 27], 1, ('x', 17), 433, 7), ([98, 145, 126, 41, 112, 232, 198], 5, ('x', 24), 3169, 7), ([98, 17, 126, 47, 112, 215, 85], 10, ('x', 31), 1367, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpshufhw", ("x", a), b, 16, cc, size))
                base = [98, 177, 126, 42, 112, 209, 27]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 254), (2, 122), (2, 6), (2, 14), (2, 62), (2, 118), (2, 124), (2, 125), (2, 127), (3, 10), (3, 74), (3, 106), (3, 40), (3, 58), (3, 34), (4, 111), (4, 113), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 39321, 13107, 1114111, 26214]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 126, 42, 112, 209, 27]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, 0x1B, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, 0x1B, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 126, 170, 112, 209, 27]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, 0x1B, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 17, 126, 175, 112, 255, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 0xFF, 0xFFFF, 1))
                m = machine(mod, k={1: 0xC3C3}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 177, 126, 41, 112, 192, 0]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x00, 0xC3C3, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 17, 126, 43, 112, 205, 39]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0x27, 0xAAAA, 0))
                m = machine(mod, k={5: 0xFFFF}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 17, 126, 173, 112, 197, 147]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 0x93, 0xFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 126, 42, 112, 209, 27]))
            self.assertEqual(m.zmm[2], model(SRC, OLD, 0x1B, 0xFFFF, 0))
            self.assertEqual(m.zmm[2] & 0xFFFF, SRC[0])
            self.assertEqual((m.zmm[2] >> 48) & 0xFFFF, SRC[3])
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFF, SRC[7])
            self.assertEqual((m.zmm[2] >> 80) & 0xFFFF, SRC[6])
            self.assertEqual((m.zmm[2] >> 112) & 0xFFFF, SRC[4])
            self.assertEqual((m.zmm[2] >> 128) & 0xFFFF, SRC[8])
            self.assertEqual((m.zmm[2] >> 192) & 0xFFFF, SRC[15])
            self.assertEqual((m.zmm[2] >> 240) & 0xFFFF, SRC[12])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 126, 42, 112, 209, 27]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 126, 170, 112, 209, 27]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 126, 170, 112, 209, 27]))
            self.assertEqual(m.zmm[2], model(SRC, OLD, 0x1B, 0xAAAA, 1))
if __name__ == "__main__": unittest.main()
