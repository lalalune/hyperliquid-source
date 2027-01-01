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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
S1 = [1229782938247303441, 2459565876494606882, 3689348814741910323, 4919131752989213764, 6148914691236517205, 7378697629483820646, 8608480567731124087, 9838263505978427528]
S2 = [11574427654092267680, 12804210592339571121, 14033993530586874562, 15263776468834178003, 16045725885737590445, 13758425323549998831, 18369618753251835629, 841341543241288621]
OLD = [81985529216486895, 18364758544493064720, 1085102592571150095, 17361641481138401520, 1393753992385309920, 1065811884109296945, 12297829382473034410, 6148914691236517205]
def model(s1, s2, old, mask, z, imm):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            out.append(s2[lane - 4 * imm] if (lane >= 4) == bool(imm) else s1[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 227, 213, 74, 58, 204, 1], 17, ('x', 4), 594, 7), ([98, 227, 213, 202, 58, 204, 1], 17, ('x', 4), 602, 7), ([98, 35, 253, 199, 58, 252, 0], 31, ('x', 20), 271, 7), ([98, 227, 245, 65, 58, 192, 0], 16, ('x', 0), 273, 7), ([98, 131, 213, 74, 58, 207, 0], 17, ('x', 31), 82, 7), ([98, 35, 157, 67, 58, 192, 1], 24, ('x', 16), 963, 7), ([98, 67, 181, 205, 58, 201, 1], 25, ('x', 9), 669, 7), ([98, 163, 245, 193, 58, 225, 1], 20, ('x', 17), 793, 7), ([98, 163, 245, 66, 58, 201, 0], 17, ('x', 17), 274, 7), ([98, 3, 157, 68, 58, 244, 1], 30, ('x', 28), 964, 7), ([98, 227, 213, 74, 58, 204, 0], 17, ('x', 4), 82, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vinserti64x4", ("x", a), b, 64, cc, size))
                base = [98, 227, 213, 74, 58, 204, 1]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 226), (1, 243), (2, 85), (2, 209), (2, 212), (2, 214), (2, 215), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (4, 59), (4, 24), (4, 56), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 65535]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 227, 213, 74, 58, 204, 1]))
                    self.assertEqual(m.zmm[17], model(S1, S2[:4], OLD, mask, 0, 1), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2[:4], OLD, mask, 0, 1) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 227, 213, 202, 58, 204, 1]))
                    self.assertEqual(m.zmm[17], model(S1, S2[:4], OLD, mask, 1, 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 227, 213, 74, 58, 204, 0]))
                    self.assertEqual(m.zmm[17], model(S1, S2[:4], OLD, mask, 0, 0), hex(mask))
                m = machine(mod, k={2: 0xB0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 163, 245, 66, 58, 201, 0]))
                self.assertEqual(m.zmm[17], model(S1, S1[:4], S1, 0xB0, 0, 0))
                m = machine(mod, k={5: 0xC0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 67, 181, 205, 58, 201, 1]))
                self.assertEqual(m.zmm[25], model(S2, S2[:4], OLD, 0xC0, 1, 1))
                m = machine(mod, k={7: 0xF0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 35, 253, 199, 58, 252, 0]))
                self.assertEqual(m.zmm[31], model(S1, S1[:4], OLD, 0xF0, 1, 0))
if __name__ == "__main__": unittest.main()
