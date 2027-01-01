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
SRC1 = [0x1000 + i for i in range(8)]
SRC2 = [0x2000 + i for i in range(8)]
IDX = [0, 8, 15, 7, 0xFFFFFFFFFFFFFFF9, 0x10, 0x123456789ABCDEF3, 14]
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            idx = old[lane] & 0xF
            out.append((src2 if idx & 8 else src1)[idx & 7])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 66, 118, 210], 2, ('x', 18), 274, 6), ([98, 178, 245, 194, 118, 210], 2, ('x', 18), 282, 6), ([98, 18, 133, 199, 118, 255], 15, ('x', 31), 511, 6), ([98, 178, 253, 65, 118, 192], 0, ('x', 16), 257, 6), ([98, 50, 149, 67, 118, 204], 9, ('x', 20), 467, 6), ([98, 18, 221, 197, 118, 197], 8, ('x', 29), 333, 6), ([98, 178, 157, 70, 118, 251], 7, ('x', 19), 454, 6), ([98, 178, 141, 68, 118, 221], 3, ('x', 21), 484, 6), ([98, 50, 229, 66, 118, 230], 12, ('x', 22), 306, 6), ([98, 178, 245, 65, 118, 201], 1, ('x', 17), 273, 6), ([98, 146, 189, 65, 118, 232], 5, ('x', 24), 385, 6), ([98, 50, 133, 71, 118, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermi2q", ("x", a), b, 8, cc, size))
                base = [98, 178, 245, 66, 118, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 15), (4, 16), (4, 18), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(IDX), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 245, 66, 118, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, IDX, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, IDX, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(IDX), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 245, 194, 118, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, IDX, mask, 1), hex(mask))
                m = machine(mod, k={7: 255}, zmm={15: pack(IDX), 31: pack(SRC2)})
                m.step(dec(mod, [98, 18, 133, 199, 118, 255]))
                self.assertEqual(m.zmm[15], model(SRC2, SRC2, IDX, 255, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(IDX), 16: pack(SRC1)})
                m.step(dec(mod, [98, 178, 253, 65, 118, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, IDX, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(IDX), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 50, 149, 67, 118, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, IDX, 0xAA, 0))
                m = machine(mod, k={5: 255}, zmm={8: pack(IDX), 20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 18, 221, 197, 118, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, IDX, 255, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 255}, zmm={2: pack(IDX), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 66, 118, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFFFFFFFFFF, SRC1[0])
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFFFFFFFFFFFFFF, SRC2[0])
            self.assertEqual((m.zmm[2] >> 128) & 0xFFFFFFFFFFFFFFFF, SRC2[7])
            self.assertEqual((m.zmm[2] >> 192) & 0xFFFFFFFFFFFFFFFF, SRC1[7])
            self.assertEqual((m.zmm[2] >> 256) & 0xFFFFFFFFFFFFFFFF, SRC2[1])
            self.assertEqual((m.zmm[2] >> 320) & 0xFFFFFFFFFFFFFFFF, SRC1[0])
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, IDX, 255, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(IDX), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 66, 118, 210])); self.assertEqual(m.zmm[2], pack(IDX))
            m = machine(mod, k={2: 0}, zmm={2: pack(IDX), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 194, 118, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 7}, zmm={2: pack(IDX), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 66, 118, 210]))
            self.assertEqual((m.zmm[2] >> 448) & 0xFFFFFFFFFFFFFFFF, SRC2[6])
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(IDX) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
