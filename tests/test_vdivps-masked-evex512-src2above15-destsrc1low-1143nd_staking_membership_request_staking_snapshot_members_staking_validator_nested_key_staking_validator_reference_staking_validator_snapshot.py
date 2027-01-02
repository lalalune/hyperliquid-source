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
def pack_q(vals):
    out = 0
    for i, v in enumerate(vals):
        try: bits = struct.unpack("<I", struct.pack("<f", v))[0]
        except OverflowError: bits = 0x7F800000 if v > 0 else 0xFF800000
        out |= bits << (32 * i)
    return out
def fdiv(a, b):
    if b == 0.0:
        return float("nan") if a == 0.0 or a != a else math.copysign(float("inf"), a) * math.copysign(1.0, b)
    return a / b
def unpack_q(value):
    return list(struct.unpack("<16f", value.to_bytes(64, "little")))
SRC1 = [1.5, -2.25, 4.0, 0.125, -0.5, 1024.0, 3.0, -7.75, 8.0, -9.0, 0.75, -1.25, 100.0, -0.375, 5.5, -12.0]
SRC2 = [0.5, 0.25, -2.0, 0.25, 0.5, -32.0, -3.0, 0.25, 2.0, -3.0, 0.25, 0.5, -25.0, 0.125, 2.75, -4.0]
SRC2B = [-0.5, 8.0, 1.25, -0.125, 2.5, 16.0, -1.5, 7.0, -4.0, 0.75, -0.25, 5.0, 8.0, -3.0, 1.25, 6.0]
OLD = [100.0, -200.0, 300.5, -400.25, 500.0, -600.0, 700.0, -800.0, 900.0, -1000.0, 1100.5, -1200.25, 1300.0, -1400.0, 1500.0, -1600.0]
def model(src2, src1, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(fdiv(src1[lane], src2[lane]))
        elif z: out.append(0.0)
        else: out.append(old[lane])
    return pack_q(out)
ALL = (1 << 16) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,177,100,74,94,209], 2, ('x', 17), 50), ([98,177,100,202,94,209], 2, ('x', 17), 58), ([98,17,124,207,94,255], 15, ('x', 31), 15), ([98,177,4,73,94,192], 0, ('x', 16), 241), ([98,49,84,75,94,204], 9, ('x', 20), 83), ([98,17,12,205,94,197], 8, ('x', 29), 237), ([98,177,116,78,94,251], 7, ('x', 19), 22), ([98,177,44,76,94,221], 3, ('x', 21), 164), ([98,49,76,74,94,230], 12, ('x', 22), 98), ([98,177,108,73,94,201], 1, ('x', 17), 33), ([98,145,60,73,94,232], 5, ('x', 24), 129), ([98,49,68,79,94,208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vdivps", ("x", a), b, 4, cc, 6))
                base = [98,177,100,74,94,209]
                bad = []
                for idx, val in [(1,241),(1,161),(1,178),(1,176),(1,179),(1,185),(1,181),(2,228),(2,96),(2,101),(2,102),(2,103),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,93),(4,95),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_q(OLD), 3: pack_q(SRC1), 17: pack_q(SRC2)})
                    m.step(dec(mod, [98,177,100,74,94,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC2, SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_q(OLD), 3: pack_q(SRC1), 17: pack_q(SRC2)})
                    m.step(dec(mod, [98,177,100,202,94,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_q(OLD), 0: pack_q(SRC1), 31: pack_q(SRC2B)})
                m.step(dec(mod, [98,17,124,207,94,255])); self.assertEqual(m.zmm[15], model(SRC2B, SRC1, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack_q(OLD), 15: pack_q(SRC1), 16: pack_q(SRC2)})
                m.step(dec(mod, [98,177,4,73,94,192])); self.assertEqual(m.zmm[0], model(SRC2, SRC1, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack_q(OLD), 5: pack_q(SRC1), 20: pack_q(SRC2B)})
                m.step(dec(mod, [98,49,84,75,94,204])); self.assertEqual(m.zmm[9], model(SRC2B, SRC1, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_q(OLD), 14: pack_q(SRC1), 29: pack_q(SRC2)})
                m.step(dec(mod, [98,17,12,205,94,197])); self.assertEqual(m.zmm[8], model(SRC2, SRC1, OLD, ALL, 1))
                # dest aliases first source (zmm3): read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack_q(SRC1), 17: pack_q(SRC2)})
                m.step(dec(mod, [98,177,100,74,94,217])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, SRC1, ALL, 0))
                m = machine(mod, k={2: 0xAAAA}, zmm={3: pack_q(SRC1), 17: pack_q(SRC2)})
                m.step(dec(mod, [98,177,100,74,94,217])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, SRC1, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_q(OLD), 3: pack_q(SRC1), 17: pack_q(SRC2)})
            m.step(dec(mod, [98,177,100,74,94,209]))
            self.assertEqual(unpack_q(m.zmm[2]), [3.0, -9.0, -2.0, 0.5, -1.0, -32.0, -1.0, -31.0, 4.0, 3.0, 3.0, -2.5, -4.0, -3.0, 2.0, 3.0])
            m = machine(mod, k={2: 0}, zmm={2: pack_q(OLD), 3: pack_q(SRC1), 17: pack_q(SRC2)})
            m.step(dec(mod, [98,177,100,74,94,209])); self.assertEqual(m.zmm[2], pack_q(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_q(OLD), 3: pack_q(SRC1), 17: pack_q(SRC2)})
            m.step(dec(mod, [98,177,100,202,94,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack_q(OLD), 3: pack_q(SRC1), 17: pack_q(SRC2)})
            m.step(dec(mod, [98,177,100,74,94,209]))
            self.assertEqual(unpack_q(m.zmm[2]), [OLD[0], -9.0, OLD[2], 0.5, OLD[4], -32.0, OLD[6], -31.0, OLD[8], 3.0, OLD[10], -2.5, OLD[12], -3.0, OLD[14], 3.0])
            m = machine(mod, k={2: 1 << 15}, zmm={2: pack_q(OLD), 3: pack_q(SRC1), 17: pack_q(SRC2)})
            m.step(dec(mod, [98,177,100,74,94,209]))
            self.assertEqual(unpack_q(m.zmm[2]), OLD[:15] + [3.0])
            # IEEE specials: div-by-zero, inf/inf, finite/inf, overflow
            inf = float("inf")
            sa = [1.0, -1.0, 0.0, inf, -inf, 1.0, -1.0, 0.0, 8.0, -8.0, 0.0, inf, 1e30, -1e30, 5.0, -5.0]
            sb = [0.0, -0.0, 0.0, inf, inf, -inf, inf, -0.0, inf, -inf, 5.0, 2.0, 1e-10, 1e-10, inf, -inf]
            m = machine(mod, k={2: ALL}, zmm={2: pack_q(OLD), 3: pack_q(sa), 17: pack_q(sb)})
            m.step(dec(mod, [98, 177, 100, 74, 94, 209]))
            bits = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual([bits[i] for i in (0, 1, 5, 6, 8, 9, 10, 11, 12, 13, 14, 15)],
                             [0x7F800000, 0x7F800000, 0x80000000, 0x80000000, 0, 0, 0, 0x7F800000, 0x7F800000, 0xFF800000, 0, 0])
            for i in (2, 3, 4, 7): self.assertTrue(math.isnan(unpack_q(m.zmm[2])[i]))
if __name__ == "__main__": unittest.main()
