import math, struct, sys, unittest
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
def pack_d(vals):
    out = 0
    for i, v in enumerate(vals): out |= struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i)
    return out
def unpack_d(value):
    return list(struct.unpack("<8d", value.to_bytes(64, "little")))
SRC1 = [1.5, -2.25, 4.0, 0.125, -0.5, 1024.0, 3.0, -7.75]
SRC2 = [2.9, -1.2, 0.5, -3.9, 1.0, -10.7, 0.0, 3.99]
SRC2B = [-0.5, 8.0, 1.25, -0.125, 2.5, 16.9, 0.0, 7.0]
OLD = [100.0, -200.0, 300.5, -400.25, 500.0, -600.0, 700.0, -800.0]
def model(src2, src1, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(math.ldexp(src1[lane], math.trunc(src2[lane])))
        elif z: out.append(0.0)
        else: out.append(old[lane])
    return pack_d(out)
ALL = (1 << 8) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 229, 74, 44, 209], 2, ('x', 17), 50), ([98, 178, 229, 202, 44, 209], 2, ('x', 17), 58), ([98, 18, 253, 207, 44, 255], 15, ('x', 31), 15), ([98, 178, 133, 73, 44, 192], 0, ('x', 16), 241), ([98, 50, 213, 75, 44, 204], 9, ('x', 20), 83), ([98, 18, 141, 205, 44, 197], 8, ('x', 29), 237), ([98, 178, 245, 78, 44, 251], 7, ('x', 19), 22), ([98, 178, 173, 76, 44, 221], 3, ('x', 21), 164), ([98, 50, 205, 74, 44, 230], 12, ('x', 22), 98), ([98, 178, 237, 73, 44, 201], 1, ('x', 17), 33), ([98, 146, 189, 73, 44, 232], 5, ('x', 24), 129), ([98, 50, 197, 79, 44, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vscalefpd", ("x", a), b, 4, cc, 6))
                base = [98,178,229,74,44,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,177),(1,179),(1,186),(2,101),(2,228),(2,230),(2,231),(2,225),(3,10),(3,42),(3,106),(3,90),(3,66),(3,72),(4,43),(4,45),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_d(OLD), 3: pack_d(SRC1), 17: pack_d(SRC2)})
                    m.step(dec(mod, [98,178,229,74,44,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC2, SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_d(OLD), 3: pack_d(SRC1), 17: pack_d(SRC2)})
                    m.step(dec(mod, [98,178,229,202,44,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_d(OLD), 0: pack_d(SRC1), 31: pack_d(SRC2B)})
                m.step(dec(mod, [98,18,253,207,44,255])); self.assertEqual(m.zmm[15], model(SRC2B, SRC1, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack_d(OLD), 15: pack_d(SRC1), 16: pack_d(SRC2)})
                m.step(dec(mod, [98,178,133,73,44,192])); self.assertEqual(m.zmm[0], model(SRC2, SRC1, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack_d(OLD), 5: pack_d(SRC1), 20: pack_d(SRC2B)})
                m.step(dec(mod, [98,50,213,75,44,204])); self.assertEqual(m.zmm[9], model(SRC2B, SRC1, OLD, 0xAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_d(OLD), 14: pack_d(SRC1), 29: pack_d(SRC2)})
                m.step(dec(mod, [98,18,141,205,44,197])); self.assertEqual(m.zmm[8], model(SRC2, SRC1, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack_d(SRC1), 17: pack_d(SRC2)})
                m.step(dec(mod, [98,178,229,74,44,217])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, SRC1, ALL, 0))
                m = machine(mod, k={2: 0xAA}, zmm={3: pack_d(SRC1), 17: pack_d(SRC2)})
                m.step(dec(mod, [98,178,229,74,44,217])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, SRC1, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_d(OLD), 3: pack_d(SRC1), 17: pack_d(SRC2)})
            m.step(dec(mod, [98,178,229,74,44,209]))
            self.assertEqual(unpack_d(m.zmm[2]), [6.0, -1.125, 4.0, 0.015625, -1.0, 1.0, 3.0, -62.0])
            m = machine(mod, k={2: 0}, zmm={2: pack_d(OLD), 3: pack_d(SRC1), 17: pack_d(SRC2)})
            m.step(dec(mod, [98,178,229,74,44,209])); self.assertEqual(m.zmm[2], pack_d(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_d(OLD), 3: pack_d(SRC1), 17: pack_d(SRC2)})
            m.step(dec(mod, [98,178,229,202,44,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAA}, zmm={2: pack_d(OLD), 3: pack_d(SRC1), 17: pack_d(SRC2)})
            m.step(dec(mod, [98,178,229,74,44,209]))
            self.assertEqual(unpack_d(m.zmm[2]), [OLD[0], -1.125, OLD[2], 0.015625, OLD[4], 1.0, OLD[6], -62.0])
            m = machine(mod, k={2: 1 << 7}, zmm={2: pack_d(OLD), 3: pack_d(SRC1), 17: pack_d(SRC2)})
            m.step(dec(mod, [98,178,229,74,44,209]))
            self.assertEqual(unpack_d(m.zmm[2]), OLD[:7] + [-62.0])
            edge1 = [1e308, -1e308, 2.0, 2.0, 0.0, float("nan"), 1.0, -0.0]
            edge2 = [10.0, 10.0, float("inf"), float("-inf"), float("inf"), 1.0, float("nan"), 5.0]
            m = machine(mod, k={2: ALL}, zmm={2: pack_d(OLD), 3: pack_d(edge1), 17: pack_d(edge2)})
            m.step(dec(mod, [98,178,229,74,44,209]))
            vals = unpack_d(m.zmm[2])
            self.assertEqual(vals[0], float("inf")); self.assertEqual(vals[1], float("-inf"))
            self.assertEqual(vals[2], float("inf")); self.assertEqual(vals[3], 0.0)
            self.assertTrue(math.isnan(vals[4])); self.assertTrue(math.isnan(vals[5])); self.assertTrue(math.isnan(vals[6]))
            self.assertEqual(vals[7], 0.0); self.assertLess(math.copysign(1.0, vals[7]), 0)
if __name__ == "__main__": unittest.main()
