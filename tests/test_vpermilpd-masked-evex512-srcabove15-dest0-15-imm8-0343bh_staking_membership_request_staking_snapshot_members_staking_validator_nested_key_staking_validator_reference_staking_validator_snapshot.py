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
SRC = [4607182418800017408, 5836965357047320849, 7066748295294624290, 8296531233541927731, 9526314171789231172, 10756097110036534613, 11985880048283838054, 13215662986531141495]
OLD = [11889503016258109440, 11961843189096186113, 12034183361934262786, 12106523534772339459, 12178863707610416132, 12251203880448492805, 12323544053286569478, 12395884226124646151]
def model(src, old, mask, z, imm):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(src[(lane & ~1) | (imm >> lane & 1)])
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 64) - 1))
    return pack(out)
class MaskedReg512SrcAbove15Imm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 179, 253, 74, 5, 210, 27], 2, ('x', 18), 434, 7), ([98, 179, 253, 202, 5, 210, 27], 2, ('x', 18), 442, 7), ([98, 19, 253, 207, 5, 255, 228], 15, ('x', 31), 3663, 7), ([98, 179, 253, 73, 5, 192, 0], 0, ('x', 16), 1, 7), ([98, 51, 253, 75, 5, 204, 255], 9, ('x', 20), 4083, 7), ([98, 19, 253, 205, 5, 197, 85], 8, ('x', 29), 1373, 7), ([98, 179, 253, 78, 5, 251, 170], 7, ('x', 19), 2726, 7), ([98, 179, 253, 76, 5, 221, 78], 3, ('x', 21), 1252, 7), ([98, 51, 253, 74, 5, 230, 147], 12, ('x', 22), 2354, 7), ([98, 179, 253, 73, 5, 201, 39], 1, ('x', 17), 625, 7), ([98, 147, 253, 73, 5, 232, 216], 5, ('x', 24), 3457, 7), ([98, 51, 253, 79, 5, 208, 108], 10, ('x', 16), 1735, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermilpd", ("x", a), b, 8, cc, size))
                base = [98, 179, 253, 74, 5, 210, 27]
                bad = []
                for idx, val in [(1, 178), (1, 177), (1, 176), (1, 243), (1, 163), (1, 191), (2, 252), (2, 254), (2, 255), (2, 125), (2, 245), (2, 249), (3, 10), (3, 42), (3, 106), (3, 90), (3, 66), (3, 72), (4, 4), (4, 6), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    for imm_raw, imm in [([98, 179, 253, 74, 5, 210, 27], 0x1B), ([98, 179, 253, 202, 5, 210, 27], 0x1B)]:
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                        m.step(dec(mod, imm_raw))
                        z = 1 if imm_raw[3] & 0x80 else 0
                        self.assertEqual(m.zmm[2], model(SRC, OLD, mask, z, imm), hex(mask))
                        self.assertEqual(m.xmm[2], model(SRC, OLD, mask, z, imm) & ((1 << 128) - 1), hex(mask))
                for imm in [0, 255, 0x55, 0xAA, 0xE4, 0x93, 0x6C]:
                    raw = [98, 179, 253, 74, 5, 210, imm]
                    m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, 255, 0, imm), hex(imm))
                m = machine(mod, k={7: 255}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 19, 253, 207, 5, 255, 228]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 255, 1, 0xE4))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 179, 253, 73, 5, 192, 0]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x55, 0, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 51, 253, 75, 5, 204, 255]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAA, 0, 255))
                m = machine(mod, k={5: 255}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 19, 253, 205, 5, 197, 85]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 255, 1, 0x55))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 179, 253, 74, 5, 210, 27]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [SRC[1], SRC[1], SRC[2], SRC[3], SRC[5], SRC[4], SRC[6], SRC[6]])
            self.assertEqual(m.zmm[2], model(SRC, OLD, 255, 0, 0x1B))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 179, 253, 74, 5, 210, 27])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 179, 253, 202, 5, 210, 27])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 128}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 179, 253, 74, 5, 210, 255]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), SRC[7])
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 179, 253, 74, 5, 210, 0]))
            self.assertEqual(m.zmm[2], pack([SRC[0], SRC[0], SRC[2], SRC[2], SRC[4], SRC[4], SRC[6], SRC[6]]))
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 179, 253, 74, 5, 210, 255]))
            self.assertEqual(m.zmm[2], pack([SRC[1], SRC[1], SRC[3], SRC[3], SRC[5], SRC[5], SRC[7], SRC[7]]))
if __name__ == "__main__": unittest.main()
