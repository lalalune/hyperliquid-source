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
OLD = [11574427654092267520, 11574427654092267521]
SRC1 = [1229782938247303424, 2459565876494606849, 3689348814741910274, 4919131752989213699]
SRC2 = [6148914691236517124, 7378697629483820549, 8608480567731123974, 9838263505978427399]
def model(src1, src2, old, mask, z):
    unpacked = [src1[0], src2[0]]
    out = []
    for lane in range(2):
        if mask >> lane & 1: out.append(unpacked[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg128BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 245, 2, 108, 210], 2, ('x', 18), 274, 6), ([98, 177, 245, 130, 108, 210], 2, ('x', 18), 282, 6), ([98, 17, 133, 135, 108, 255], 15, ('x', 31), 511, 6), ([98, 177, 253, 1, 108, 192], 0, ('x', 16), 257, 6), ([98, 49, 149, 3, 108, 204], 9, ('x', 20), 467, 6), ([98, 17, 221, 133, 108, 197], 8, ('x', 29), 333, 6), ([98, 177, 157, 6, 108, 251], 7, ('x', 19), 454, 6), ([98, 177, 141, 4, 108, 221], 3, ('x', 21), 484, 6), ([98, 49, 229, 2, 108, 230], 12, ('x', 22), 306, 6), ([98, 177, 245, 1, 108, 201], 1, ('x', 17), 273, 6), ([98, 145, 189, 1, 108, 232], 5, ('x', 24), 385, 6), ([98, 49, 133, 7, 108, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpunpcklqdq", ("x", a), b, 16, cc, size))
                base = [98, 177, 245, 2, 108, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 34), (3, 66), (3, 98), (3, 0), (3, 18), (3, 10), (4, 109), (4, 98), (4, 106), (4, 0), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 3, 2, 1, 1099511627779, 514]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 128), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 245, 2, 108, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 245, 130, 108, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0x3}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 133, 135, 108, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 0x3, 1))
                m = machine(mod, k={1: 0x2}, zmm={0: pack(OLD), 16: pack(SRC1)})
                m.step(dec(mod, [98, 177, 253, 1, 108, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, OLD, 0x2, 0))
                m = machine(mod, k={3: 0x2}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 149, 3, 108, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0x2, 0))
                m = machine(mod, k={5: 0x3}, zmm={8: pack(OLD), 20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 17, 221, 133, 108, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 0x3, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0x3}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 2, 108, 210]))
            self.assertEqual(m.zmm[2], pack([SRC1[0], SRC2[0]]))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 2, 108, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 130, 108, 210]))
            self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
