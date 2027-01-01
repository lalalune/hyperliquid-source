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
OLD = [286326784, 286327041, 320012802, 320013059, 353698820, 353699077, 387384838, 387385095]
SRC = [1515847680, 1532690689, 1515848194, 1532691203, 1583219716, 1600062725, 1583220230, 1600063239]
def model(src, old, imm, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            out.append(src[(lane & 4) | ((imm >> (2 * (lane & 3))) & 3)])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg256SrcAbove15Imm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 125, 42, 112, 209, 27], 2, ('x', 17), 434, 7), ([98, 177, 125, 170, 112, 209, 27], 2, ('x', 17), 442, 7), ([98, 17, 125, 175, 112, 255, 255], 15, ('x', 31), 4095, 7), ([98, 177, 125, 41, 112, 192, 0], 0, ('x', 16), 1, 7), ([98, 17, 125, 43, 112, 205, 39], 9, ('x', 29), 627, 7), ([98, 17, 125, 173, 112, 197, 147], 8, ('x', 29), 2365, 7), ([98, 177, 125, 46, 112, 251, 228], 7, ('x', 19), 3654, 7), ([98, 177, 125, 44, 112, 221, 78], 3, ('x', 21), 1252, 7), ([98, 49, 125, 42, 112, 230, 57], 12, ('x', 22), 914, 7), ([98, 177, 125, 41, 112, 201, 27], 1, ('x', 17), 433, 7), ([98, 145, 125, 41, 112, 232, 198], 5, ('x', 24), 3169, 7), ([98, 17, 125, 47, 112, 215, 85], 10, ('x', 31), 1367, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpshufd", ("x", a), b, 8, cc, size))
                base = [98, 177, 125, 42, 112, 209, 27]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 253), (2, 121), (2, 124), (2, 126), (2, 127), (2, 61), (3, 10), (3, 74), (3, 106), (3, 40), (3, 58), (3, 34), (4, 111), (4, 113), (4, 114), (4, 4), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 153, 51, 1048831, 102]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 125, 42, 112, 209, 27]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, 0x1B, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, 0x1B, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 125, 170, 112, 209, 27]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, 0x1B, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 17, 125, 175, 112, 255, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 0xFF, 0xFF, 1))
                m = machine(mod, k={1: 0xC3}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 177, 125, 41, 112, 192, 0]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x00, 0xC3, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 17, 125, 43, 112, 205, 39]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0x27, 0xAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 17, 125, 173, 112, 197, 147]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 0x93, 0xFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 125, 42, 112, 209, 27]))
            self.assertEqual(m.zmm[2], model(SRC, OLD, 0x1B, 0xFF, 0))
            # imm 0x1B: lane0 sel3, lane1 sel2, lane2 sel1, lane3 sel0
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, SRC[3])
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, SRC[2])
            self.assertEqual((m.zmm[2] >> 96) & 0xFFFFFFFF, SRC[0])
            self.assertEqual((m.zmm[2] >> 128) & 0xFFFFFFFF, SRC[7])
            self.assertEqual((m.zmm[2] >> 224) & 0xFFFFFFFF, SRC[4])
            self.assertEqual(m.zmm[2] >> 256, 0)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 125, 42, 112, 209, 27]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 125, 170, 112, 209, 27]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAA}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 125, 170, 112, 209, 27]))
            self.assertEqual(m.zmm[2], model(SRC, OLD, 0x1B, 0xAA, 1))
if __name__ == "__main__": unittest.main()
