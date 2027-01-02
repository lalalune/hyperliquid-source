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
def pack_q(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
def unpack_q(value):
    return [(value >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
OLD = [0xA0000000 + i for i in range(16)]
SRC = [0x10000000 + 0x01010101 * i for i in range(16)]
SRCB = [0xDEAD0000 + i if i % 2 else i for i in range(16)]
def model(src, old, mask, z):
    packed = [src[lane] for lane in range(16) if mask >> lane & 1]
    rest = [0] * (16 - len(packed)) if z else old[len(packed):]
    return pack_q(packed + rest)
ALL = 0xFFFF
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,125,74,139,202], 2, ('x', 17), 2), ([98,226,125,202,139,202], 2, ('x', 17), 10), ([98,66,125,207,139,255], 15, ('x', 31), 15), ([98,226,125,73,139,192], 0, ('x', 16), 1), ([98,194,125,75,139,225], 9, ('x', 20), 3), ([98,66,125,205,139,232], 8, ('x', 29), 13), ([98,226,125,78,139,223], 7, ('x', 19), 6), ([98,226,125,76,139,235], 3, ('x', 21), 4), ([98,194,125,74,139,244], 12, ('x', 22), 2), ([98,226,125,73,139,201], 1, ('x', 17), 1), ([98,98,125,73,139,197], 5, ('x', 24), 1), ([98,194,125,79,139,194], 10, ('x', 16), 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcompressd", ("x", a), b, 4, cc, 6))
                base = [98,226,125,74,139,202]
                bad = []
                for idx, val in [(1,162),(1,242),(1,227),(1,225),(1,230),(1,234),(2,253),(2,124),(2,126),(2,127),(2,117),(2,121),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,138),(4,140),(4,0),(5,138),(5,74),(5,10)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C, 0x0001, 0x8000, 0x1234]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
                    m.step(dec(mod, [98,226,125,74,139,202]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
                    m.step(dec(mod, [98,226,125,202,139,202]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_q(OLD), 31: pack_q(SRCB)})
                m.step(dec(mod, [98,66,125,207,139,255])); self.assertEqual(m.zmm[15], model(SRCB, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack_q(OLD), 16: pack_q(SRC)})
                m.step(dec(mod, [98,226,125,73,139,192])); self.assertEqual(m.zmm[0], model(SRC, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack_q(OLD), 20: pack_q(SRCB)})
                m.step(dec(mod, [98,194,125,75,139,225])); self.assertEqual(m.zmm[9], model(SRCB, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 0x0F0F}, zmm={8: pack_q(OLD), 29: pack_q(SRC)})
                m.step(dec(mod, [98,66,125,205,139,232])); self.assertEqual(m.zmm[8], model(SRC, OLD, 0x0F0F, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
            m.step(dec(mod, [98,226,125,74,139,202])); self.assertEqual(unpack_q(m.zmm[2]), SRC)
            m = machine(mod, k={2: 0}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
            m.step(dec(mod, [98,226,125,74,139,202])); self.assertEqual(m.zmm[2], pack_q(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
            m.step(dec(mod, [98,226,125,202,139,202])); self.assertEqual(m.zmm[2], 0)
            # alternating mask: odd source lanes pack into low 8, upper 8 keep old (merging) or zero ({z})
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
            m.step(dec(mod, [98,226,125,74,139,202]))
            self.assertEqual(unpack_q(m.zmm[2]), [SRC[i] for i in range(1, 16, 2)] + OLD[8:])
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
            m.step(dec(mod, [98,226,125,202,139,202]))
            self.assertEqual(unpack_q(m.zmm[2]), [SRC[i] for i in range(1, 16, 2)] + [0] * 8)
            # only first and last source lanes selected: they land in lanes 0 and 1, rest old/zero
            m = machine(mod, k={2: 0x8001}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
            m.step(dec(mod, [98,226,125,74,139,202]))
            self.assertEqual(unpack_q(m.zmm[2]), [SRC[0], SRC[15]] + OLD[2:])
            m = machine(mod, k={2: 0x8001}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
            m.step(dec(mod, [98,226,125,202,139,202]))
            self.assertEqual(unpack_q(m.zmm[2]), [SRC[0], SRC[15]] + [0] * 14)
            # single high lane selected lands in lane 0, not lane 15
            m = machine(mod, k={2: 0x8000}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
            m.step(dec(mod, [98,226,125,202,139,202]))
            self.assertEqual(unpack_q(m.zmm[2]), [SRC[15]] + [0] * 15)
if __name__ == "__main__": unittest.main()
