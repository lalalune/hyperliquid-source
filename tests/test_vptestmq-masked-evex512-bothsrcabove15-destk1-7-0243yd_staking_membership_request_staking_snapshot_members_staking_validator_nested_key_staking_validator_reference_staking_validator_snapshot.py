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
SRC1 = [9223372036854775808, 9223372036854775807, 18446744073709551615, 0, 9223372036854775809, 255, 18446744073709551360, 4611686018427387904]
SRC2 = [9223372036854775808, 9223372036854775808, 9223372036854775807, 18446744073709551615, 0, 18446744073709551615, 9223372036854775808, 13835058055282163712]
def model(s1, s2, writemask):
    out = 0
    for lane in range(8):
        bit = 1 if (s1[lane] >> 63) & 1 and (s2[lane] >> 63) & 1 else 0
        if bit and (writemask >> lane) & 1: out |= 1 << lane
    return out
class MaskedReg512BothSrcAbove15DestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 67, 39, 210], 2, ('x', 18), 275, 6), ([98, 178, 253, 71, 39, 200], 1, ('x', 16), 263, 6), ([98, 146, 133, 65, 39, 255], 7, ('x', 31), 497, 6), ([98, 178, 149, 69, 39, 220], 3, ('x', 20), 469, 6), ([98, 146, 221, 66, 39, 237], 5, ('x', 29), 322, 6), ([98, 178, 157, 70, 39, 227], 4, ('x', 19), 454, 6), ([98, 178, 229, 68, 39, 246], 6, ('x', 22), 308, 6), ([98, 146, 189, 65, 39, 208], 2, ('x', 24), 385, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vptestmq", ("k", a), b, 8, cc, size))
                base = [98, 178, 245, 67, 39, 210]
                bad = []
                for idx, val in [(1, 50), (1, 242), (1, 162), (1, 177), (1, 179), (1, 186), (2, 117), (2, 244), (2, 246), (2, 247), (2, 241), (3, 195), (3, 35), (3, 3), (3, 99), (3, 83), (3, 75), (3, 64), (4, 40), (4, 0), (5, 146), (5, 18), (5, 194)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: 0xFF, 3: mask}, zmm={17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 245, 67, 39, 210]))
                    self.assertEqual(m.k[2], model(SRC1, SRC2, mask), hex(mask))
                    self.assertEqual(m.k[3], mask)
                m = machine(mod, k={7: 0xFF}, zmm={16: pack(SRC1)})
                m.step(dec(mod, [98, 178, 253, 71, 39, 200]))
                self.assertEqual(m.k[1], model(SRC1, SRC1, 0xFF))
                m = machine(mod, k={1: 0xAA}, zmm={31: pack(SRC2)})
                m.step(dec(mod, [98, 146, 133, 65, 39, 255]))
                self.assertEqual(m.k[7], model(SRC2, SRC2, 0xAA))
                m = machine(mod, k={5: 0x55}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 178, 149, 69, 39, 220]))
                self.assertEqual(m.k[3], model(SRC1, SRC2, 0x55))
                # dest equals writemask: writemask read before write
                m = machine(mod, k={2: 0xF0}, zmm={17: pack(SRC1), 18: pack(SRC2)})
                m.step(dec(mod, [98, 178, 245, 66, 39, 210]))
                self.assertEqual(m.k[2], model(SRC1, SRC2, 0xF0))
    def test_anchors(self):
        for mod in MODULES:
            full = 0xFF
            sign = [0x8000000000000000] * 8
            nosign = [0x7FFFFFFFFFFFFFFF] * 8
            m = machine(mod, k={3: full}, zmm={17: pack(sign), 18: pack(sign)})
            m.step(dec(mod, [98, 178, 245, 67, 39, 210])); self.assertEqual(m.k[2], full)
            m = machine(mod, k={3: full}, zmm={17: pack(sign), 18: pack(nosign)})
            m.step(dec(mod, [98, 178, 245, 67, 39, 210])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: full}, zmm={17: pack([0] * 8), 18: pack([0xFFFFFFFFFFFFFFFF] * 8)})
            m.step(dec(mod, [98, 178, 245, 67, 39, 210])); self.assertEqual(m.k[2], 0)
            # non-sign bits ignored
            m = machine(mod, k={3: full}, zmm={17: pack(nosign), 18: pack([0xFFFFFFFFFFFFFFFF] * 8)})
            m.step(dec(mod, [98, 178, 245, 67, 39, 210])); self.assertEqual(m.k[2], 0)
            # writemask clear bits zeroed, never merged with old dest
            m = machine(mod, k={2: full, 3: 0}, zmm={17: pack(sign), 18: pack(sign)})
            m.step(dec(mod, [98, 178, 245, 67, 39, 210])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: full, 3: 1 << 7}, zmm={17: pack(sign), 18: pack(sign)})
            m.step(dec(mod, [98, 178, 245, 67, 39, 210])); self.assertEqual(m.k[2], 1 << 7)
            self.assertEqual(model(SRC1, SRC2, full), 0b01000001)
if __name__ == "__main__": unittest.main()
