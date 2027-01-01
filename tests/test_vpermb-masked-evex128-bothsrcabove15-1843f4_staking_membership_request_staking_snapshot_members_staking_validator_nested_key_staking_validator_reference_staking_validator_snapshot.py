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
def machine(mod, k=None, xmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (xmm or {}).items():
        m.xmm[i] = v; m.zmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    return m
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
OLD = [160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175]
IDX = [243, 18, 160, 127, 5, 230, 65, 152, 45, 180, 201, 58, 107, 216, 135, 80]
TAB = [16, 19, 22, 25, 28, 31, 34, 37, 40, 43, 46, 49, 52, 55, 58, 61]
def model(idx, tab, old, mask, z):
    out = []
    for i in range(16):
        if mask >> i & 1: out.append(tab[idx[i] & 15])
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
class MaskedReg128BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 2, 141, 210], 2, ('x', 18), 81, 6), ([98, 178, 117, 130, 141, 210], 2, ('x', 18), 337, 6), ([98, 18, 5, 135, 141, 255], 15, ('x', 31), 511, 6), ([98, 178, 125, 1, 141, 192], 0, ('x', 16), 48, 6), ([98, 50, 21, 3, 141, 204], 9, ('x', 20), 125, 6), ([98, 18, 61, 133, 141, 197], 8, ('x', 29), 440, 6), ([98, 146, 101, 6, 141, 251], 7, ('x', 27), 211, 6), ([98, 178, 85, 4, 141, 222], 3, ('x', 22), 149, 6), ([98, 18, 77, 2, 141, 230], 12, ('x', 30), 86, 6), ([98, 178, 117, 1, 141, 201], 1, ('x', 17), 49, 6), ([98, 146, 29, 131, 141, 232], 5, ('x', 24), 380, 6), ([98, 50, 5, 7, 141, 211], 10, ('x', 19), 255, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermb", ("x", a), b, 16, cc, size))
                base = [98, 178, 117, 2, 141, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 34), (3, 66), (3, 98), (3, 0), (3, 18), (3, 10), (4, 140), (4, 0), (4, 54), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 39321, 13107, 1114111, 26214]:
                    m = machine(mod, k={2: mask}, xmm={2: pack(OLD), 17: pack(IDX), 18: pack(TAB)})
                    m.step(dec(mod, [98, 178, 117, 2, 141, 210]))
                    self.assertEqual(m.xmm[2], model(IDX, TAB, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.zmm[2], model(IDX, TAB, OLD, mask, 0), hex(mask))
                    m = machine(mod, k={2: mask}, xmm={2: pack(OLD), 17: pack(IDX), 18: pack(TAB)})
                    m.step(dec(mod, [98, 178, 117, 130, 141, 210]))
                    self.assertEqual(m.xmm[2], model(IDX, TAB, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, xmm={15: pack(OLD), 31: pack(IDX)})
                m.xmm[31] = pack(IDX)
                # table is also xmm31 in this encoding; use TAB as both via separate setup below
                m = machine(mod, k={7: 0xFFFF}, xmm={15: pack(OLD), 31: pack(TAB)})
                # index==table register: model with idx=TAB bytes
                m.step(dec(mod, [98, 18, 5, 135, 141, 255]))
                self.assertEqual(m.xmm[15], model(TAB, TAB, OLD, 0xFFFF, 1))
                m = machine(mod, k={1: 0xC3C3}, xmm={0: pack(OLD), 16: pack(TAB)})
                m.step(dec(mod, [98, 178, 125, 1, 141, 192]))
                self.assertEqual(m.xmm[0], model(TAB, TAB, OLD, 0xC3C3, 0))
                m = machine(mod, k={3: 0xAAAA}, xmm={9: pack(OLD), 29: pack(IDX), 20: pack(TAB)})
                m.step(dec(mod, [98, 50, 21, 3, 141, 204]))
                self.assertEqual(m.xmm[9], model(IDX, TAB, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 0xFFFF}, xmm={8: pack(OLD), 24: pack(IDX), 29: pack(TAB)})
                m.step(dec(mod, [98, 18, 61, 133, 141, 197]))
                self.assertEqual(m.xmm[8], model(IDX, TAB, OLD, 0xFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, xmm={2: pack(OLD), 17: pack(IDX), 18: pack(TAB)})
            m.step(dec(mod, [98, 178, 117, 2, 141, 210]))
            self.assertEqual(m.xmm[2], model(IDX, TAB, OLD, 0xFFFF, 0))
            self.assertEqual(m.xmm[2] & 0xFF, TAB[3])
            self.assertEqual((m.xmm[2] >> 8) & 0xFF, TAB[2])
            self.assertEqual((m.xmm[2] >> 16) & 0xFF, TAB[0])
            self.assertEqual((m.xmm[2] >> 24) & 0xFF, TAB[15])
            self.assertEqual((m.xmm[2] >> 120) & 0xFF, TAB[0])
            m = machine(mod, k={2: 0}, xmm={2: pack(OLD), 17: pack(IDX), 18: pack(TAB)})
            m.step(dec(mod, [98, 178, 117, 2, 141, 210]))
            self.assertEqual(m.xmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, xmm={2: pack(OLD), 17: pack(IDX), 18: pack(TAB)})
            m.step(dec(mod, [98, 178, 117, 130, 141, 210]))
            self.assertEqual(m.xmm[2], 0)
            m = machine(mod, k={2: 0xAAAA}, xmm={2: pack(OLD), 17: pack(IDX), 18: pack(TAB)})
            m.step(dec(mod, [98, 178, 117, 130, 141, 210]))
            self.assertEqual(m.xmm[2], model(IDX, TAB, OLD, 0xAAAA, 1))
if __name__ == "__main__": unittest.main()
