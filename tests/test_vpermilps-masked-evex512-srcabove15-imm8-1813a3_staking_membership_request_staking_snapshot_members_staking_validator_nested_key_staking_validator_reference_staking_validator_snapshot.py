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
OLD = [286326784, 286327041, 320012802, 320013059, 353698820, 353699077, 387384838, 387385095, 421070856, 421071113, 454756874, 454757131, 488442892, 488443149, 522128910, 522129167]
SRC = [1515847680, 1532690689, 1515848194, 1532691203, 1583219716, 1600062725, 1583220230, 1600063239, 1515849736, 1532692745, 1515850250, 1532693259, 1583221772, 1600064781, 1583222286, 1600065295]
def model(src, old, imm, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            out.append(src[(lane & 12) | ((imm >> (2 * (lane & 3))) & 3)])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15Imm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 179, 125, 74, 4, 209, 27], 2, ('x', 17), 434, 7), ([98, 179, 125, 202, 4, 209, 27], 2, ('x', 17), 442, 7), ([98, 19, 125, 207, 4, 255, 255], 15, ('x', 31), 4095, 7), ([98, 179, 125, 73, 4, 192, 0], 0, ('x', 16), 1, 7), ([98, 19, 125, 75, 4, 205, 39], 9, ('x', 29), 627, 7), ([98, 19, 125, 205, 4, 197, 147], 8, ('x', 29), 2365, 7), ([98, 179, 125, 78, 4, 251, 228], 7, ('x', 19), 3654, 7), ([98, 179, 125, 76, 4, 221, 78], 3, ('x', 21), 1252, 7), ([98, 51, 125, 74, 4, 230, 57], 12, ('x', 22), 914, 7), ([98, 179, 125, 73, 4, 201, 27], 1, ('x', 17), 433, 7), ([98, 147, 125, 73, 4, 232, 198], 5, ('x', 24), 3169, 7), ([98, 19, 125, 79, 4, 215, 85], 10, ('x', 31), 1367, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermilps", ("x", a), b, 16, cc, size))
                base = [98, 179, 125, 74, 4, 209, 27]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 178), (1, 243), (1, 163), (1, 187), (1, 183), (2, 253), (2, 121), (2, 5), (2, 13), (2, 61), (2, 117), (2, 124), (2, 126), (2, 127), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 5), (4, 0), (4, 54), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 39321, 13107, 1114111, 26214]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 179, 125, 74, 4, 209, 27]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, 0x1B, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, 0x1B, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 179, 125, 202, 4, 209, 27]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, 0x1B, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 19, 125, 207, 4, 255, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 0xFF, 0xFFFF, 1))
                m = machine(mod, k={1: 0xC3C3}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 179, 125, 73, 4, 192, 0]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x00, 0xC3C3, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 19, 125, 75, 4, 205, 39]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0x27, 0xAAAA, 0))
                m = machine(mod, k={5: 0xFFFF}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 19, 125, 205, 4, 197, 147]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 0x93, 0xFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 179, 125, 74, 4, 209, 27]))
            self.assertEqual(m.zmm[2], model(SRC, OLD, 0x1B, 0xFFFF, 0))
            # imm 0x1B: lane0 sel3, lane1 sel2, lane2 sel1, lane3 sel0
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, SRC[3])
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, SRC[2])
            self.assertEqual((m.zmm[2] >> 96) & 0xFFFFFFFF, SRC[0])
            self.assertEqual((m.zmm[2] >> 128) & 0xFFFFFFFF, SRC[7])
            self.assertEqual((m.zmm[2] >> 224) & 0xFFFFFFFF, SRC[4])
            self.assertEqual((m.zmm[2] >> 256) & 0xFFFFFFFF, SRC[11])
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, SRC[12])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 179, 125, 74, 4, 209, 27]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 179, 125, 202, 4, 209, 27]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 179, 125, 202, 4, 209, 27]))
            self.assertEqual(m.zmm[2], model(SRC, OLD, 0x1B, 0xAAAA, 1))
if __name__ == "__main__": unittest.main()
