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
    for i, v in enumerate(vals): out |= struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i)
    return out
INF = float("inf"); NAN = float("nan")
SRC1 = [1.5, -2.0, 0.0, INF, NAN, -0.0, 3.25, -INF]
SRC2 = [1.5, 2.0, -1.0, INF, 1.0, 0.0, 3.5, NAN]
def model(s1, s2, writemask, imm):
    out = 0
    for lane in range(8):
        a = s1[lane]; b = s2[lane]
        unord = a != a or b != b
        bit = [a == b, a < b, a <= b, unord, a != b, not a < b, not a <= b, not unord, a == b or unord, not a >= b, not a > b, False, a != b and not unord, a >= b, a > b, True][imm & 15]
        if bit and (writemask >> lane) & 1: out |= 1 << lane
    return out
class MaskedReg512BothSrcAbove15DestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 245, 67, 194, 210, 0], 2, ('x', 18), 275, 7), ([98, 177, 253, 71, 194, 200, 1], 1, ('x', 16), 775, 7), ([98, 145, 133, 65, 194, 255, 31], 7, ('x', 31), 16369, 7), ([98, 177, 149, 69, 194, 220, 2], 3, ('x', 20), 1493, 7), ([98, 145, 221, 66, 194, 237, 3], 5, ('x', 29), 1858, 7), ([98, 177, 157, 70, 194, 227, 4], 4, ('x', 19), 2502, 7), ([98, 177, 229, 68, 194, 246, 5], 6, ('x', 22), 2868, 7), ([98, 145, 189, 65, 194, 208, 6], 2, ('x', 24), 3457, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcmppd", ("k", a), b, 8, cc, size))
                base = [98, 177, 245, 67, 194, 210, 0]
                bad = []
                for idx, val in [(1, 49), (1, 241), (1, 161), (1, 176), (1, 178), (1, 179), (1, 185), (1, 181), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 195), (3, 3), (3, 35), (3, 99), (3, 83), (3, 75), (3, 64), (4, 198), (4, 30), (5, 18), (5, 82), (5, 194), (6, 32), (6, 255)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in range(32):
                    for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                        m = machine(mod, k={2: 0xFF, 3: mask}, zmm={17: pack(SRC1), 18: pack(SRC2)})
                        m.step(dec(mod, [98, 177, 245, 67, 194, 210, imm]))
                        self.assertEqual(m.k[2], model(SRC1, SRC2, mask, imm), (imm, hex(mask)))
                        self.assertEqual(m.k[3], mask)
                m = machine(mod, k={7: 0xFF}, zmm={16: pack(SRC1)})
                m.step(dec(mod, [98, 177, 253, 71, 194, 200, 1]))
                self.assertEqual(m.k[1], model(SRC1, SRC1, 0xFF, 1))
                m = machine(mod, k={1: 0xAA}, zmm={31: pack(SRC2)})
                m.step(dec(mod, [98, 145, 133, 65, 194, 255, 31]))
                self.assertEqual(m.k[7], model(SRC2, SRC2, 0xAA, 31))
                m = machine(mod, k={5: 0x55}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 177, 149, 69, 194, 220, 2]))
                self.assertEqual(m.k[3], model(SRC1, SRC2, 0x55, 2))
                # dest equals writemask: writemask read before write
                m = machine(mod, k={2: 0xF0}, zmm={17: pack(SRC1), 18: pack(SRC2)})
                m.step(dec(mod, [98, 177, 245, 66, 194, 210, 4]))
                self.assertEqual(m.k[2], model(SRC1, SRC2, 0xF0, 4))
    def test_anchors(self):
        for mod in MODULES:
            full = 0xFF
            # -0.0 == 0.0, +inf == +inf, NaN unordered
            m = machine(mod, k={3: full}, zmm={17: pack([-0.0] * 8), 18: pack([0.0] * 8)})
            m.step(dec(mod, [98, 177, 245, 67, 194, 210, 0])); self.assertEqual(m.k[2], full)
            m = machine(mod, k={3: full}, zmm={17: pack([INF] * 8), 18: pack([INF] * 8)})
            m.step(dec(mod, [98, 177, 245, 67, 194, 210, 13])); self.assertEqual(m.k[2], full)
            m = machine(mod, k={3: full}, zmm={17: pack([NAN] * 8), 18: pack([1.0] * 8)})
            m.step(dec(mod, [98, 177, 245, 67, 194, 210, 3])); self.assertEqual(m.k[2], full)
            m = machine(mod, k={3: full}, zmm={17: pack([NAN] * 8), 18: pack([1.0] * 8)})
            m.step(dec(mod, [98, 177, 245, 67, 194, 210, 7])); self.assertEqual(m.k[2], 0)
            # eq_uq true on NaN, neq_oq false on NaN, lt false on NaN, nlt true on NaN
            for imm, want in [(8, full), (12, 0), (1, 0), (5, full), (24, full), (28, 0)]:
                m = machine(mod, k={3: full}, zmm={17: pack([NAN] * 8), 18: pack([NAN] * 8)})
                m.step(dec(mod, [98, 177, 245, 67, 194, 210, imm])); self.assertEqual(m.k[2], want, imm)
            # false predicate gives 0, true predicate gives writemask
            m = machine(mod, k={3: full}, zmm={17: pack([0.0] * 8), 18: pack([0.0] * 8)})
            m.step(dec(mod, [98, 177, 245, 67, 194, 210, 11])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: 0xAA}, zmm={17: pack([0.0] * 8), 18: pack([1.0] * 8)})
            m.step(dec(mod, [98, 177, 245, 67, 194, 210, 15])); self.assertEqual(m.k[2], 0xAA)
            # writemask clear bits zeroed, never merged with old dest
            m = machine(mod, k={2: full, 3: 0}, zmm={17: pack([0.0] * 8), 18: pack([0.0] * 8)})
            m.step(dec(mod, [98, 177, 245, 67, 194, 210, 15])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: full, 3: 1 << 7}, zmm={17: pack([0.0] * 8), 18: pack([0.0] * 8)})
            m.step(dec(mod, [98, 177, 245, 67, 194, 210, 15])); self.assertEqual(m.k[2], 1 << 7)
            self.assertEqual(model(SRC1, SRC2, full, 0), 0b00101001)
            self.assertEqual(model(SRC1, SRC2, full, 1), 0b01000010)
if __name__ == "__main__": unittest.main()
