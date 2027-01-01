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
SRC1 = [1229782938247303441, 2459565876494606882, 3689348814741910323, 4919131752989213764]
SRC2 = [2459565876494606882, 4919131752989213764, 7378697629483820646, 9838263505978427528]
OLD = [12297829382473034410, 13527612320720337851, 14757395258967641292, 15987178197214944733]
def model(src1, src2, old, mask, z):
    unpacked = [src1[1], src2[1], src1[3], src2[3]]
    out = []
    for lane in range(4):
        if mask >> lane & 1: out.append(unpacked[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg256BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 245, 34, 109, 210], 2, ('x', 18), 274, 6), ([98, 177, 245, 162, 109, 210], 2, ('x', 18), 282, 6), ([98, 17, 133, 167, 109, 255], 15, ('x', 31), 511, 6), ([98, 177, 253, 33, 109, 192], 0, ('x', 16), 257, 6), ([98, 49, 149, 35, 109, 204], 9, ('x', 20), 467, 6), ([98, 17, 221, 165, 109, 197], 8, ('x', 29), 333, 6), ([98, 177, 157, 38, 109, 251], 7, ('x', 19), 454, 6), ([98, 177, 141, 36, 109, 221], 3, ('x', 21), 484, 6), ([98, 49, 229, 34, 109, 230], 12, ('x', 22), 306, 6), ([98, 177, 245, 33, 109, 201], 1, ('x', 17), 273, 6), ([98, 145, 189, 33, 109, 232], 5, ('x', 24), 385, 6), ([98, 49, 133, 39, 109, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpunpckhqdq", ("x", a), b, 32, cc, size))
                base = [98, 177, 245, 34, 109, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 108), (4, 110), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 15, 10, 5, 9, 6, 1048591, 3]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 256), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 245, 34, 109, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 256), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 245, 162, 109, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xF}, zmm={31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 133, 167, 109, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 0xF, 1))
                m = machine(mod, k={1: 0x5}, zmm={16: pack(SRC2)})
                m.step(dec(mod, [98, 177, 253, 33, 109, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, [0] * 4, 0x5, 0))
                m = machine(mod, k={3: 0xA}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 149, 35, 109, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, [0] * 4, 0xA, 0))
                m = machine(mod, k={5: 0xF}, zmm={20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 17, 221, 165, 109, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 0xF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xA}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 34, 109, 210]))
            self.assertEqual(m.zmm[2] & ((1 << 64) - 1), OLD[0])
            self.assertEqual((m.zmm[2] >> 64) & ((1 << 64) - 1), SRC2[1])
            self.assertEqual((m.zmm[2] >> 128) & ((1 << 64) - 1), OLD[2])
            self.assertEqual((m.zmm[2] >> 192) & ((1 << 64) - 1), SRC2[3])
            m = machine(mod, k={2: 0x5}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 34, 109, 210]))
            self.assertEqual(m.zmm[2] & ((1 << 64) - 1), SRC1[1])
            self.assertEqual((m.zmm[2] >> 128) & ((1 << 64) - 1), SRC1[3])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 34, 109, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 162, 109, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 34, 109, 210]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0xF, 0))
if __name__ == "__main__": unittest.main()
