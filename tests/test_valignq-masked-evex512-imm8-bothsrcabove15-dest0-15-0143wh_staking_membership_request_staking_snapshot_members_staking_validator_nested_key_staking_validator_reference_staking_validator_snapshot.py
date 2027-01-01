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
SRC1 = [160, 161, 162, 163, 164, 165, 166, 167]
SRC2 = [176, 177, 178, 179, 180, 181, 182, 183]
OLD = [1229782938247303441, 2459565876494606882, 3689348814741910323, 4919131752989213764, 6148914691236517205, 7378697629483820646, 8608480567731124087, 9838263505978427528]
def model(s1, s2, old, mask, z, imm):
    concat = list(s2) + list(s1)
    count = imm & 7
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(concat[count + lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 179, 245, 66, 3, 210, 3], 2, ('x', 18), 1810, 7), ([98, 179, 245, 194, 3, 210, 3], 2, ('x', 18), 1818, 7), ([98, 19, 133, 199, 3, 255, 7], 15, ('x', 31), 4095, 7), ([98, 179, 253, 65, 3, 192, 0], 0, ('x', 16), 257, 7), ([98, 51, 149, 67, 3, 204, 5], 9, ('x', 20), 3027, 7), ([98, 19, 221, 197, 3, 197, 2], 8, ('x', 29), 1357, 7), ([98, 179, 157, 70, 3, 251, 1], 7, ('x', 19), 966, 7), ([98, 179, 141, 68, 3, 221, 6], 3, ('x', 21), 3556, 7), ([98, 51, 229, 66, 3, 230, 4], 12, ('x', 22), 2354, 7), ([98, 179, 245, 65, 3, 201, 255], 1, ('x', 17), 130833, 7), ([98, 147, 189, 65, 3, 232, 8], 5, ('x', 24), 4481, 7), ([98, 51, 133, 71, 3, 208, 9], 10, ('x', 16), 5111, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("valignq", ("x", a), b, 8, cc, size))
                base = [98, 179, 245, 66, 3, 210, 3]
                bad = []
                for idx, val in [(1, 243), (1, 163), (1, 178), (1, 177), (1, 176), (1, 183), (1, 187), (2, 117), (2, 244), (2, 246), (2, 247), (2, 241), (3, 64), (3, 2), (3, 34), (3, 98), (3, 82), (3, 74), (4, 64), (4, 0), (4, 255), (4, 2), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 179, 245, 66, 3, 210, 3]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0, 3), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0, 3) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 179, 245, 194, 3, 210, 3]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1, 3), hex(mask))
                for imm in range(16):
                    m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 179, 245, 66, 3, 210, imm]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 255, 0, imm), imm)
                m = machine(mod, k={7: 255}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 19, 133, 199, 3, 255, 7]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 255, 1, 7))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 16: pack(SRC1)})
                m.step(dec(mod, [98, 179, 253, 65, 3, 192, 0]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, OLD, 0x55, 0, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 51, 149, 67, 3, 204, 5]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xAA, 0, 5))
                m = machine(mod, k={5: 255}, zmm={8: pack(OLD), 20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 19, 221, 197, 3, 197, 2]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 255, 1, 2))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 179, 245, 66, 3, 210, 0]))
            self.assertEqual(m.zmm[2], pack(SRC2))
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 179, 245, 66, 3, 210, 7]))
            self.assertEqual(m.zmm[2] & ((1 << 64) - 1), SRC2[7])
            self.assertEqual((m.zmm[2] >> 64) & ((1 << 64) - 1), SRC1[0])
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), SRC1[6])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 179, 245, 66, 3, 210, 3])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 179, 245, 194, 3, 210, 3])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 128}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 179, 245, 66, 3, 210, 3]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), SRC1[2])
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
            m = machine(mod, k={1: 255}, zmm={1: pack(OLD), 17: pack(SRC1)})
            m.step(dec(mod, [98, 179, 245, 65, 3, 201, 255]))
            self.assertEqual(m.zmm[1], model(SRC1, SRC1, OLD, 255, 0, 255))
if __name__ == "__main__": unittest.main()
