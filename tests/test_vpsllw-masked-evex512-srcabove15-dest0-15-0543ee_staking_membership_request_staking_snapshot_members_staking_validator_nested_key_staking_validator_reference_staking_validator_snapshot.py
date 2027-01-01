import struct, sys, unittest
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
    for i, v in enumerate(vals): out |= (v & ((1 << 16) - 1)) << (16 * i)
    return out
SRC = [32769, 65535, 35243, 30292, 32768, 255, 43690, 21845, 4660, 65244, 1, 32767, 49153, 3855, 61680, 4951, 9320, 39612, 57072, 4369, 8738, 17476, 34952, 48879, 51966, 24589, 42405, 23130, 65280, 240, 4080, 57345]
OLD = [4660, 9029, 13398, 17767, 22136, 26505, 30874, 35243, 39612, 43981, 48350, 52719, 57088, 61457, 290, 4659, 9028, 13397, 17766, 22135, 26504, 30873, 35242, 39611, 43980, 48349, 52718, 57087, 61456, 289, 4658, 9027]
def model(old, mask, z, imm):
    out = []
    for lane in range(32):
        if mask >> lane & 1: out.append(0 if imm >= 16 else (SRC[lane] << imm) & ((1 << 16) - 1))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 109, 74, 113, 241, 5], 2, ('x', 17), 82, 7), ([98, 177, 109, 202, 113, 241, 5], 2, ('x', 17), 90, 7), ([98, 145, 5, 207, 113, 247, 255], 15, ('x', 31), 4095, 7), ([98, 177, 125, 73, 113, 240, 0], 0, ('x', 16), 1, 7), ([98, 177, 53, 75, 113, 244, 15], 9, ('x', 20), 243, 7), ([98, 145, 61, 205, 113, 245, 16], 8, ('x', 29), 269, 7), ([98, 177, 69, 78, 113, 243, 1], 7, ('x', 19), 22, 7), ([98, 177, 101, 76, 113, 245, 8], 3, ('x', 21), 132, 7), ([98, 177, 29, 74, 113, 246, 127], 12, ('x', 22), 2034, 7), ([98, 177, 117, 73, 113, 241, 4], 1, ('x', 17), 65, 7), ([98, 145, 85, 73, 113, 240, 33], 5, ('x', 24), 529, 7), ([98, 177, 45, 79, 113, 240, 17], 10, ('x', 16), 279, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsllw", ("x", a), b, 2, cc, size))
                base = [98, 177, 109, 74, 113, 241, 5]
                bad = []
                for idx, val in [(1, 49), (1, 241), (1, 161), (1, 178), (1, 179), (1, 176), (1, 185), (1, 181), (2, 237), (2, 108), (2, 110), (2, 111), (2, 105), (3, 10), (3, 42), (3, 106), (3, 90), (3, 66), (3, 72), (4, 114), (4, 115), (4, 0), (4, 255), (5, 209), (5, 225), (5, 193), (5, 177), (5, 113), (5, 249), (5, 233)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0, 1, 5, 8, 15, 16, 17, 31, 127, 255]:
                    for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 65535, 4294901760, 1010580540]:
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                        m.step(dec(mod, [98, 177, 109, 74, 113, 241, imm]))
                        self.assertEqual(m.zmm[2], model(OLD, mask, 0, imm), (imm, hex(mask)))
                        self.assertEqual(m.xmm[2], model(OLD, mask, 0, imm) & ((1 << 128) - 1))
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                        m.step(dec(mod, [98, 177, 109, 202, 113, 241, imm]))
                        self.assertEqual(m.zmm[2], model(OLD, mask, 1, imm), (imm, hex(mask)))
                m = machine(mod, k={7: 4294967295}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 145, 5, 207, 113, 247, 255]))
                self.assertEqual(m.zmm[15], 0)
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 177, 125, 73, 113, 240, 0]))
                self.assertEqual(m.zmm[0], model(OLD, 0x55, 0, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 177, 53, 75, 113, 244, 15]))
                self.assertEqual(m.zmm[9], model(OLD, 0xAA, 0, 15))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 4294967295}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 109, 74, 113, 241, 1]))
            lanes = [(m.zmm[2] >> (16 * i)) & ((1 << 16) - 1) for i in range(32)]
            self.assertEqual(lanes, [2, 65534, 4950, 60584, 0, 510, 21844, 43690, 9320, 64952, 2, 65534, 32770, 7710, 57824, 9902, 18640, 13688, 48608, 8738, 17476, 34952, 4368, 32222, 38396, 49178, 19274, 46260, 65024, 480, 8160, 49154])
            for imm in [16, 17, 255]:
                m = machine(mod, k={2: 4294967295}, zmm={2: pack(OLD), 17: pack(SRC)})
                m.step(dec(mod, [98, 177, 109, 74, 113, 241, imm])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 109, 74, 113, 241, 5])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 109, 202, 113, 241, 5])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 2147483648}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 109, 74, 113, 241, 8]))
            self.assertEqual(m.zmm[2], model(OLD, 2147483648, 0, 8))
if __name__ == "__main__": unittest.main()
