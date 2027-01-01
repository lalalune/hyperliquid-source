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
S1 = [81985529216486895, 18364758544493064720, 12297829382473034410, 6148914691236517205, 18374966859414961920, 1085102592571150095, 9223372036854775809, 16045690984503098046]
S2 = [1229782938247303441, 2459565876494606882, 3689348814741910323, 4919131752989213764, 6148914691236517205, 7378697629483820646, 8608480567731124087, 9838263505978427528]
OLD = [81985529216486895, 17357386176853808775, 1393753992385309920, 18446744069414584320, 4294967295, 11936128518282651045, 6510615555426900570, 1311768467294899695]
def model(s2, s3, old, mask, z, imm):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            a, b, c = old[lane], s2[lane], s3[lane]
            v = 0
            for bit in range(64):
                idx = ((a >> bit & 1) << 2) | ((b >> bit & 1) << 1) | (c >> bit & 1)
                v |= (imm >> idx & 1) << bit
            out.append(v)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 227, 213, 74, 37, 204, 150], 17, ('x', 4), 22882, 7), ([98, 227, 213, 202, 37, 204, 228], 17, ('x', 4), 24138, 7), ([98, 35, 253, 199, 37, 252, 0], 31, ('x', 20), 65551, 7), ([98, 227, 253, 73, 37, 192, 255], 16, ('x', 0), 4081, 7), ([98, 131, 133, 66, 37, 207, 78], 17, ('x', 31), 128226, 7), ([98, 35, 253, 67, 37, 192, 27], 24, ('x', 16), 65971, 7), ([98, 67, 181, 205, 37, 201, 147], 25, ('x', 9), 39229, 7), ([98, 163, 245, 70, 37, 225, 39], 20, ('x', 17), 70262, 7), ([98, 163, 245, 66, 37, 201, 177], 17, ('x', 17), 72466, 7), ([98, 3, 157, 68, 37, 244, 108], 30, ('x', 28), 116420, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpternlogq", ("x", a), b, 64, cc, size))
                base = [98, 227, 213, 74, 37, 204, 150]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 226), (1, 243), (2, 85), (2, 209), (2, 212), (2, 214), (2, 215), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (4, 36), (4, 38), (4, 218), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 511]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 227, 213, 74, 37, 204, 150]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0, 0x96), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0, 0x96) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 227, 213, 202, 37, 204, 228]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1, 0xE4), hex(mask))
                for imm in (0x00, 0xFF, 0x96, 0xE4, 0x80, 0x01, 0xFE, 0x6C, 0xB1, 0x93):
                    raw = list([98, 227, 213, 74, 37, 204, 150]); raw[6] = imm
                    m = machine(mod, k={2: 0xFF}, zmm={17: pack(OLD), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, 0xFF, 0, imm), hex(imm))
                m = machine(mod, k={2: 0xB0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 163, 245, 66, 37, 201, 177]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xB0, 0, 0xB1))
                m = machine(mod, k={5: 0xC0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 67, 181, 205, 37, 201, 147]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xC0, 1, 0x93))
                m = machine(mod, k={7: 0xF0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S2)})
                m.step(dec(mod, [98, 35, 253, 199, 37, 252, 0]))
                self.assertEqual(m.zmm[31], model(S1, S2, OLD, 0xF0, 1, 0x00))
if __name__ == "__main__": unittest.main()
