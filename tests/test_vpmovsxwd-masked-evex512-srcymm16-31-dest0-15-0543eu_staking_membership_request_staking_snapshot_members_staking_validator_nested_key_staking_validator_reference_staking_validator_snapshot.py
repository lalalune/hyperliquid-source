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
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
def pack16(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 16) - 1)) << (16 * i)
    return out
SRC1 = [0, 1, 65535, 32768, 32767, 4660, 43981, 32769, 65534, 255, 65280, 21845, 43690, 57005, 48879, 258]
SRC2 = [0, 1, 65535, 32768, 32767, 4660, 43981, 32769, 65534, 255, 65280, 21845, 43690, 57005, 48879, 258]
OLD = [3221225472, 3221225473, 3221225474, 3221225475, 3221225476, 3221225477, 3221225478, 3221225479, 3221225480, 3221225481, 3221225482, 3221225483, 3221225484, 3221225485, 3221225486, 3221225487]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(16):
        w = s1[lane] & ((1 << 16) - 1); computed = w | 0xFFFF0000 if w & 0x8000 else w
        if mask >> lane & 1: out.append(computed)
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 32) - 1))
    return pack(out)
class MaskedReg512SrcYmmAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 125, 74, 35, 209], 2, ('x', 17), 2, 6), ([98, 178, 125, 202, 35, 209], 2, ('x', 17), 10, 6), ([98, 18, 125, 207, 35, 255], 15, ('x', 31), 15, 6), ([98, 178, 125, 73, 35, 192], 0, ('x', 16), 1, 6), ([98, 50, 125, 75, 35, 204], 9, ('x', 20), 3, 6), ([98, 18, 125, 205, 35, 197], 8, ('x', 29), 13, 6), ([98, 178, 125, 78, 35, 251], 7, ('x', 19), 6, 6), ([98, 178, 125, 76, 35, 221], 3, ('x', 21), 4, 6), ([98, 50, 125, 74, 35, 230], 12, ('x', 22), 2, 6), ([98, 178, 125, 73, 35, 201], 1, ('x', 17), 1, 6), ([98, 146, 125, 73, 35, 232], 5, ('x', 24), 1, 6), ([98, 50, 125, 79, 35, 208], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovsxwd", ("x", a), b, 16, cc, size))
                base = [98, 178, 125, 74, 35, 209]
                bad = []
                for idx, val in [(1, 242), (1, 162), (1, 177), (1, 179), (1, 176), (1, 186), (1, 182), (2, 253), (2, 124), (2, 126), (2, 127), (2, 109), (2, 121), (3, 106), (3, 42), (3, 10), (3, 90), (3, 66), (3, 72), (4, 36), (4, 34), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack16(SRC1), 18: pack16(SRC2)})
                    m.step(dec(mod, [98, 178, 125, 74, 35, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack16(SRC1), 18: pack16(SRC2)})
                    m.step(dec(mod, [98, 178, 125, 202, 35, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 65535}, zmm={15: pack(OLD), 31: pack16(SRC1)})
                m.step(dec(mod, [98, 18, 125, 207, 35, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 65535, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack16(SRC1)})
                m.step(dec(mod, [98, 178, 125, 73, 35, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 29: pack16(SRC1), 20: pack16(SRC2)})
                m.step(dec(mod, [98, 50, 125, 75, 35, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 65535}, zmm={8: pack(OLD), 20: pack16(SRC1), 29: pack16(SRC2)})
                m.step(dec(mod, [98, 18, 125, 205, 35, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 65535, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 17: pack16(SRC1), 18: pack16(SRC2)})
            m.step(dec(mod, [98, 178, 125, 74, 35, 209]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes, [0, 1, 4294967295, 4294934528, 32767, 4660, 4294945741, 4294934529, 4294967294, 255, 4294967040, 21845, 4294945450, 4294958765, 4294950639, 258])
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 65535, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack16(SRC1), 18: pack16(SRC2)})
            m.step(dec(mod, [98, 178, 125, 74, 35, 209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack16(SRC1), 18: pack16(SRC2)})
            m.step(dec(mod, [98, 178, 125, 202, 35, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 32768}, zmm={2: pack(OLD), 17: pack16(SRC1), 18: pack16(SRC2)})
            m.step(dec(mod, [98, 178, 125, 74, 35, 209]))
            self.assertEqual((m.zmm[2] >> 480) & ((1 << 32) - 1), 258)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
