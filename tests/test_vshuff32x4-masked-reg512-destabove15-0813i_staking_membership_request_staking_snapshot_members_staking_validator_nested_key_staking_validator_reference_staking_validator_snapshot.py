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
S1 = [268435456, 285278465, 302121474, 318964483, 335807492, 352650501, 369493510, 386336519, 403179528, 420022537, 436865546, 453708555, 470551564, 487394573, 504237582, 521080591]
S2 = [536870912, 570556930, 604242948, 637928966, 671614984, 705301002, 738987020, 772673038, 806359056, 840045074, 873731092, 907417110, 941103128, 974789146, 1008475164, 1042161182]
OLD = [805306368, 855835395, 906364422, 956893449, 1007422476, 1057951503, 1108480530, 1159009557, 1209538584, 1260067611, 1310596638, 1361125665, 1411654692, 1462183719, 1512712746, 1563241773]
def model(s1, s2, old, mask, z, imm):
    sel = [imm & 3, imm >> 2 & 3, imm >> 4 & 3, imm >> 6 & 3]
    out = []
    for lane in range(16):
        chunk = lane // 4
        src = s1 if chunk < 2 else s2
        cand = src[sel[chunk] * 4 + lane % 4]
        if mask >> lane & 1: out.append(cand)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 227, 85, 74, 35, 204, 27], 17, ('x', 4), 13906, 7), ([98, 227, 85, 202, 35, 204, 27], 17, ('x', 4), 13914, 7), ([98, 35, 93, 199, 35, 252, 228], 31, ('x', 20), 117071, 7), ([98, 227, 125, 73, 35, 192, 0], 16, ('x', 0), 1, 7), ([98, 131, 85, 74, 35, 207, 255], 17, ('x', 31), 130642, 7), ([98, 35, 125, 67, 35, 192, 27], 24, ('x', 16), 14083, 7), ([98, 67, 53, 205, 35, 201, 228], 25, ('x', 9), 116893, 7), ([98, 163, 117, 198, 35, 225, 27], 20, ('x', 17), 14110, 7), ([98, 163, 117, 66, 35, 201, 27], 17, ('x', 17), 14098, 7), ([98, 3, 29, 68, 35, 244, 255], 30, ('x', 28), 131012, 7), ([98, 227, 85, 74, 35, 204, 0], 17, ('x', 4), 82, 7), ([98, 227, 85, 74, 35, 204, 255], 17, ('x', 4), 130642, 7), ([98, 227, 117, 66, 35, 204, 27], 17, ('x', 4), 14098, 7), ([98, 163, 85, 74, 35, 201, 228], 17, ('x', 17), 116818, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vshuff32x4", ("x", a), b, 64, cc, size))
                base = [98, 227, 85, 74, 35, 204, 27]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 226), (1, 243), (2, 213), (2, 81), (2, 84), (2, 86), (2, 87), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (4, 34), (4, 36), (4, 26), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 15420, 131071, 16777215]:
                    for raw, z, imm in (([98, 227, 85, 74, 35, 204, 27], 0, 0x1b), ([98, 227, 85, 202, 35, 204, 27], 1, 0x1b), ([98, 227, 85, 74, 35, 204, 0], 0, 0x00), ([98, 227, 85, 74, 35, 204, 255], 0, 0xff), ([98, 227, 85, 74, 35, 204, 228], 0, 0xe4)):
                        m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                        m.step(dec(mod, raw))
                        exp = model(S1, S2, OLD, mask, z, imm)
                        self.assertEqual(m.zmm[17], exp, (hex(mask), z, hex(imm)))
                        self.assertEqual(m.xmm[17], exp & ((1 << 128) - 1))
                # alias dest=src1=src2=17, imm=0x1b
                m = machine(mod, k={2: 0xB0B0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 163, 117, 66, 35, 201, 27]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xB0B0, 0, 0x1b))
                # alias dest=src1=17, src2=4
                m = machine(mod, k={2: 0x0FF0}, zmm={17: pack(S1), 4: pack(S2)})
                m.step(dec(mod, [98, 227, 117, 66, 35, 204, 27]))
                self.assertEqual(m.zmm[17], model(S1, S2, S1, 0x0FF0, 0, 0x1b))
                # alias dest=src2=17, src1=5, imm=0xe4
                m = machine(mod, k={2: 0xF00F}, zmm={17: pack(S2), 5: pack(S1)})
                m.step(dec(mod, [98, 163, 85, 74, 35, 201, 228]))
                self.assertEqual(m.zmm[17], model(S1, S2, S2, 0xF00F, 0, 0xe4))
                # dest25 src1=src2=9, k5, zeroing, imm=0xe4
                m = machine(mod, k={5: 0xC0C0}, zmm={25: pack(OLD), 9: pack(S1)})
                m.step(dec(mod, [98, 67, 53, 205, 35, 201, 228]))
                self.assertEqual(m.zmm[25], model(S1, S1, OLD, 0xC0C0, 1, 0xe4))
                # dest31 src1=src2=20, k7, zeroing, imm=0xe4
                m = machine(mod, k={7: 0xF0F0}, zmm={31: pack(OLD), 20: pack(S1)})
                m.step(dec(mod, [98, 35, 93, 199, 35, 252, 228]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xF0F0, 1, 0xe4))
                # dest16 src1=src2=0, k1, merging, imm=0
                m = machine(mod, k={1: 0x00FF}, zmm={16: pack(OLD), 0: pack(S2)})
                m.step(dec(mod, [98, 227, 125, 73, 35, 192, 0]))
                self.assertEqual(m.zmm[16], model(S2, S2, OLD, 0x00FF, 0, 0x00))
if __name__ == "__main__": unittest.main()
