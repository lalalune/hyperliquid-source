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
def pack_f(vals):
    out = 0
    for i, v in enumerate(vals): out |= struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
    return out
def pack_bits(vals):
    out = 0
    for i, v in enumerate(vals): out |= v << (32 * i)
    return out
def unpack_f(value):
    return list(struct.unpack("<16f", value.to_bytes(64, "little")))
def unpack_bits(value):
    return [(value >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
SRC1 = [1.5, -2.25, 4.0, 0.125, -0.5, 1024.0, 3.0, -7.75, 0.25, -1.0, 16.5, -0.375, 2.0, -64.0, 0.0625, 9.5]
SRC2 = [2.9, -1.5, -2.1, 3.99, 1.0, -4.7, 0.9, -0.9, 5.5, -3.3, 2.0, 4.1, -1.99, 6.0, -5.5, 1.5]
SRC2B = [0.5, -2.9, 1.9, -1.1, 3.0, -3.9, 2.5, 0.1, -4.4, 1.1, -1.0, 5.9, -6.2, 2.9, 4.0, -3.0]
OLD = [100.0, -200.0, 300.5, -400.25, 500.0, -600.0, 700.0, -800.0, 900.5, -1000.0, 1100.25, -1200.5, 1300.0, -1400.75, 1500.5, -1600.0]
def model(src2, src1, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(math.ldexp(src1[lane], math.trunc(src2[lane])))
        elif z: out.append(0.0)
        else: out.append(old[lane])
    return pack_f(out)
ALL = (1 << 16) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 101, 74, 44, 209], 2, ('x', 17), 50), ([98, 178, 101, 202, 44, 209], 2, ('x', 17), 58), ([98, 18, 125, 207, 44, 255], 15, ('x', 31), 15), ([98, 178, 5, 73, 44, 192], 0, ('x', 16), 241), ([98, 50, 85, 75, 44, 204], 9, ('x', 20), 83), ([98, 18, 13, 205, 44, 197], 8, ('x', 29), 237), ([98, 178, 117, 78, 44, 251], 7, ('x', 19), 22), ([98, 178, 45, 76, 44, 221], 3, ('x', 21), 164), ([98, 50, 77, 74, 44, 230], 12, ('x', 22), 98), ([98, 178, 109, 73, 44, 201], 1, ('x', 17), 33), ([98, 146, 61, 73, 44, 232], 5, ('x', 24), 129), ([98, 50, 69, 79, 44, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vscalefps", ("x", a), b, 4, cc, 6))
                base = [98,178,101,74,44,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,179),(1,177),(1,176),(2,229),(2,100),(2,102),(2,103),(2,97),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,43),(4,45),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
                    m.step(dec(mod, [98,178,101,74,44,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC2, SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
                    m.step(dec(mod, [98,178,101,202,44,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_f(OLD), 0: pack_f(SRC1), 31: pack_f(SRC2B)})
                m.step(dec(mod, [98,18,125,207,44,255])); self.assertEqual(m.zmm[15], model(SRC2B, SRC1, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack_f(OLD), 15: pack_f(SRC1), 16: pack_f(SRC2)})
                m.step(dec(mod, [98,178,5,73,44,192])); self.assertEqual(m.zmm[0], model(SRC2, SRC1, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack_f(OLD), 5: pack_f(SRC1), 20: pack_f(SRC2B)})
                m.step(dec(mod, [98,50,85,75,44,204])); self.assertEqual(m.zmm[9], model(SRC2B, SRC1, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_f(OLD), 14: pack_f(SRC1), 29: pack_f(SRC2)})
                m.step(dec(mod, [98,18,13,205,44,197])); self.assertEqual(m.zmm[8], model(SRC2, SRC1, OLD, ALL, 1))
                # dest aliases first source (zmm3): read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack_f(SRC1), 17: pack_f(SRC2)})
                m.step(dec(mod, [98,178,101,74,44,217])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, SRC1, ALL, 0))
                m = machine(mod, k={2: 0xAAAA}, zmm={3: pack_f(SRC1), 17: pack_f(SRC2)})
                m.step(dec(mod, [98,178,101,74,44,217])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, SRC1, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98,178,101,74,44,209]))
            # trunc toward zero: 2.9 -> x4, -1.5 -> x1/2, -0.9 -> x1, 0.9 -> x1
            self.assertEqual(unpack_f(m.zmm[2]), [6.0, -1.125, 1.0, 1.0, -1.0, 64.0, 3.0, -7.75, 8.0, -0.125, 66.0, -6.0, 1.0, -4096.0, 0.001953125, 19.0])
            m = machine(mod, k={2: 0}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98,178,101,74,44,209])); self.assertEqual(m.zmm[2], pack_f(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98,178,101,202,44,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98,178,101,74,44,209]))
            self.assertEqual(unpack_f(m.zmm[2]), [OLD[0], -1.125, OLD[2], 1.0, OLD[4], 64.0, OLD[6], -7.75, OLD[8], -0.125, OLD[10], -6.0, OLD[12], -4096.0, OLD[14], 19.0])
            m = machine(mod, k={2: 1 << 15}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98,178,101,74,44,209]))
            self.assertEqual(unpack_f(m.zmm[2]), OLD[:15] + [19.0])
    def test_specials(self):
        # src1 bits, src2 values, expected bits per lane (hand computed)
        src1_bits = [0x7F800000, 0xFF800000, 0x00000000, 0x80000000, 0x3F800000, 0xBF800000, 0x7FC00000, 0x3F800000, 0x7E967699, 0xFE967699, 0x00000001, 0x00000003, 0x3F800000, 0x3F800000, 0x3F800000, 0x3F800000]
        src2 = [float("-inf"), float("inf"), float("inf"), float("-inf"), float("inf"), float("-inf"), 1.0, float("nan"), 10.0, 10.0, -1.0, -1.0, 127.9, 128.0, -149.0, -150.0]
        expected = [0x7FC00000, 0xFF800000, 0x7FC00000, 0x80000000, 0x7F800000, 0x80000000, 0x7FC00000, 0x7FC00000, 0x7F800000, 0xFF800000, 0x00000000, 0x00000002, 0x7F000000, 0x7F800000, 0x00000001, 0x00000000]
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_f(OLD), 3: pack_bits(src1_bits), 17: pack_f(src2)})
            m.step(dec(mod, [98,178,101,74,44,209]))
            self.assertEqual(unpack_bits(m.zmm[2]), expected)
if __name__ == "__main__": unittest.main()
