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
S2 = [536870912, 570556930, 604242948, 637928966, 671614984, 705301002, 738987020, 772673038]
OLD = [805306368, 855835395, 906364422, 956893449, 1007422476, 1057951503, 1108480530, 1159009557, 1209538584, 1260067611, 1310596638, 1361125665, 1411654692, 1462183719, 1512712746, 1563241773]
def model(s1, s2, old, mask, z, half):
    out = []
    for lane in range(16):
        ins = s2[lane % 8] if lane // 8 == half else s1[lane]
        if mask >> lane & 1: out.append(ins)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 227, 85, 74, 58, 204, 1], 17, ('x', 4), 594, 7), ([98, 227, 85, 202, 58, 204, 1], 17, ('x', 4), 602, 7), ([98, 227, 85, 74, 58, 204, 0], 17, ('x', 4), 82, 7), ([98, 227, 125, 73, 58, 192, 0], 16, ('x', 0), 1, 7), ([98, 131, 5, 199, 58, 199, 1], 16, ('x', 31), 1023, 7), ([98, 67, 53, 205, 58, 201, 0], 25, ('x', 9), 157, 7), ([98, 35, 125, 199, 58, 252, 1], 31, ('x', 20), 783, 7), ([98, 35, 93, 67, 58, 249, 0], 31, ('x', 17), 323, 7), ([98, 163, 117, 66, 58, 201, 1], 17, ('x', 17), 786, 7), ([98, 3, 29, 68, 58, 198, 1], 24, ('x', 30), 964, 7), ([98, 131, 117, 198, 58, 225, 0], 20, ('x', 25), 286, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vinserti32x8", ("x", a), b, 64, cc, size))
                base = [98, 227, 85, 74, 58, 204, 1]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 226), (1, 243), (2, 213), (2, 81), (2, 84), (2, 86), (2, 87), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (4, 56), (4, 59), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x3C3C, 0x1FFFF, 0xFFFFFF]:
                    for raw, half, z in [([98, 227, 85, 74, 58, 204, 1], 1, 0), ([98, 227, 85, 202, 58, 204, 1], 1, 1), ([98, 227, 85, 74, 58, 204, 0], 0, 0)]:
                        m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2) | (0xDEAD << 256)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, z, half), (hex(mask), half, z))
                        self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, z, half) & ((1 << 128) - 1))
                m = machine(mod, k={2: 0xB0B0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 163, 117, 66, 58, 201, 1]))
                self.assertEqual(m.zmm[17], model(S1, S1[:8], S1, 0xB0B0, 0, 1))
                m = machine(mod, k={5: 0xC0C0}, zmm={25: pack(OLD), 9: pack(S1)})
                m.step(dec(mod, [98, 67, 53, 205, 58, 201, 0]))
                self.assertEqual(m.zmm[25], model(S1, S1[:8], OLD, 0xC0C0, 1, 0))
                m = machine(mod, k={7: 0xF0F0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S2)})
                m.step(dec(mod, [98, 35, 125, 199, 58, 252, 1]))
                self.assertEqual(m.zmm[31], model(S1, S2, OLD, 0xF0F0, 1, 1))
                m = machine(mod, k={1: 0xFFFF}, zmm={16: pack(OLD), 0: pack(S1)})
                m.step(dec(mod, [98, 227, 125, 73, 58, 192, 0]))
                self.assertEqual(m.zmm[16], model(S1, S1[:8], OLD, 0xFFFF, 0, 0))
if __name__ == "__main__": unittest.main()
