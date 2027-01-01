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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
SRC1 = [81985529216486895, 17361641481138401520, 12297829382473034410, 6148914691236517205, 18446744073709551615, 0, 9223372036854775809, 1085102592571150095]
SRC2 = [18364758544493064720, 1085102592571150095, 6148914691236517205, 12297829382473034410, 0, 18446744073709551615, 9223372036854775806, 3689348814741910323]
OLD = [11936128518282651045, 1311768467294899695, 14757395258967641292, 3689348814741910323, 9223372036854775808, 4294967295, 16045690984503098046, 1229782938533634594]
def model(old, src1, src2, mask, z, imm):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            val = 0
            for bit in range(64):
                idx = (((old[lane] >> bit) & 1) << 2) | (((src1[lane] >> bit) & 1) << 1) | ((src2[lane] >> bit) & 1)
                if imm >> idx & 1: val |= 1 << bit
            out.append(val)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 179, 245, 66, 37, 210, 85], 2, ('x', 18), 43794, 7), ([98, 179, 245, 194, 37, 210, 85], 2, ('x', 18), 43802, 7), ([98, 19, 133, 199, 37, 255, 255], 15, ('x', 31), 131071, 7), ([98, 179, 253, 65, 37, 192, 0], 0, ('x', 16), 257, 7), ([98, 51, 149, 67, 37, 204, 202], 9, ('x', 20), 103891, 7), ([98, 19, 221, 197, 37, 197, 232], 8, ('x', 29), 119117, 7), ([98, 179, 157, 70, 37, 251, 150], 7, ('x', 19), 77254, 7), ([98, 179, 141, 68, 37, 221, 60], 3, ('x', 21), 31204, 7), ([98, 51, 229, 66, 37, 230, 240], 12, ('x', 22), 123186, 7), ([98, 179, 245, 65, 37, 201, 170], 1, ('x', 17), 87313, 7), ([98, 147, 189, 65, 37, 232, 15], 5, ('x', 24), 8065, 7), ([98, 51, 133, 71, 37, 208, 129], 10, ('x', 16), 66551, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpternlogq", ("x", a), b, 8, cc, size))
                base = [98, 179, 245, 66, 37, 210, 85]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 178), (1, 243), (1, 163), (1, 187), (1, 183), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 36), (4, 38), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 15, 240, 90]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 179, 245, 66, 37, 210, 85]))
                    self.assertEqual(m.zmm[2], model(OLD, SRC1, SRC2, mask, 0, 0x55), hex(mask))
                    self.assertEqual(m.xmm[2], model(OLD, SRC1, SRC2, mask, 0, 0x55) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 179, 245, 194, 37, 210, 85]))
                    self.assertEqual(m.zmm[2], model(OLD, SRC1, SRC2, mask, 1, 0x55), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 19, 133, 199, 37, 255, 255]))
                self.assertEqual(m.zmm[15], model(OLD, SRC1, SRC1, 0xFF, 1, 0xFF))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 16: pack(SRC2)})
                m.step(dec(mod, [98, 179, 253, 65, 37, 192, 0]))
                self.assertEqual(m.zmm[0], model(OLD, SRC2, SRC2, 0x55, 0, 0x00))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 51, 149, 67, 37, 204, 202]))
                self.assertEqual(m.zmm[9], model(OLD, SRC1, SRC2, 0xAA, 0, 0xCA))
                m = machine(mod, k={5: 0xFF}, zmm={8: pack(OLD), 20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 19, 221, 197, 37, 197, 232]))
                self.assertEqual(m.zmm[8], model(OLD, SRC1, SRC2, 0xFF, 1, 0xE8))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAA}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 179, 245, 66, 37, 210, 85]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFFFFFFFFFF, OLD[0])
            self.assertEqual(m.zmm[2], model(OLD, SRC1, SRC2, 0xAA, 0, 0x55))
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 179, 245, 66, 37, 210, 85]))
            self.assertEqual(m.zmm[2], model(OLD, SRC1, SRC2, 0xFF, 0, 0x55))
            # imm8 0x55 has only even truth-table entries set (third-source bit 0), so result is bitwise NOT of third source
            self.assertEqual(m.zmm[2] & 0xFFFFFFFFFFFFFFFF, ~SRC2[0] & 0xFFFFFFFFFFFFFFFF)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 179, 245, 66, 37, 210, 85])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 179, 245, 194, 37, 210, 85])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1<<7}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 179, 245, 66, 37, 210, 85]))
            self.assertEqual(m.zmm[2] >> 448, model(OLD, SRC1, SRC2, 0xFF, 0, 0x55) >> 448)
            self.assertEqual(m.zmm[2] & ((1<<448)-1), pack(OLD) & ((1<<448)-1))
if __name__ == "__main__": unittest.main()
