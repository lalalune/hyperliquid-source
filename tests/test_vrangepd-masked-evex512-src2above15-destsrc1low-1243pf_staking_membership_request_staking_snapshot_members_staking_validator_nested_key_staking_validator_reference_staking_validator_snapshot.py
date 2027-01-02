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
def bits(v): return struct.unpack("<Q", struct.pack("<d", v))[0]
def pack_d(vals):
    out = 0
    for i, v in enumerate(vals): out |= bits(v) << (64 * i)
    return out
def pack_bits(vals):
    out = 0
    for i, v in enumerate(vals): out |= v << (64 * i)
    return out
def unpack_d(value):
    return list(struct.unpack("<8d", value.to_bytes(64, "little")))
def unpack_bits(value):
    return [(value >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
SRC1 = [1.5, -2.25, 4.0, -0.125, -0.5, 1024.0, -3.0, 7.75]
SRC2 = [-2.0, 1.0, -4.5, 0.25, 0.75, -512.0, -3.5, 7.75]
SRC2B = [0.5, -9.0, 2.0, -1.0, 3.0, -2048.0, 6.0, -7.75]
OLD = [100.0, -200.0, 300.5, -400.25, 500.0, -600.0, 700.0, -800.0]
def lane_model(a, b, imm):
    op, sc = imm & 3, imm >> 2 & 3
    if op == 0: sel = a if a < b else b
    elif op == 1: sel = a if a > b else b
    elif op == 2: sel = a if abs(a) < abs(b) else b if abs(b) < abs(a) else (a if a < 0 or bits(a) >> 63 else b)
    else: sel = a if abs(a) > abs(b) else b if abs(b) > abs(a) else (b if bits(a) >> 63 else a)
    sign = (bits(a) >> 63) if sc == 0 else (bits(sel) >> 63) if sc == 1 else 0 if sc == 2 else 1
    return (bits(sel) & ~(1 << 63)) | sign << 63
def model(src1, src2, old, mask, z, imm):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(lane_model(src1[lane], src2[lane], imm))
        elif z: out.append(0)
        else: out.append(bits(old[lane]))
    return pack_bits(out)
ALL = (1 << 8) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,179,229,74,80,209,5], 2, ('x', 17), 1330), ([98,179,229,202,80,209,245], 2, ('x', 17), 62778), ([98,19,253,207,80,255,0], 15, ('x', 31), 15), ([98,179,133,73,80,192,15], 0, ('x', 16), 4081), ([98,51,213,75,80,204,10], 9, ('x', 20), 2643), ([98,19,141,205,80,197,6], 8, ('x', 29), 1773), ([98,179,245,78,80,251,9], 7, ('x', 19), 2326), ([98,179,173,76,80,221,12], 3, ('x', 21), 3236), ([98,51,205,74,80,230,3], 12, ('x', 22), 866), ([98,179,237,73,80,201,0], 1, ('x', 17), 33), ([98,147,189,73,80,232,7], 5, ('x', 24), 1921), ([98,51,197,79,80,208,14], 10, ('x', 16), 3703)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vrangepd", ("x", a), b, 8, cc, 7))
                base = [98,179,229,74,80,209,5]
                bad = []
                for idx, val in [(1,243),(1,163),(1,178),(1,177),(1,176),(2,101),(2,225),(2,228),(2,230),(2,231),(3,10),(3,42),(3,106),(3,90),(3,66),(3,72),(4,81),(4,79),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_d(OLD), 3: pack_d(SRC1), 17: pack_d(SRC2)})
                    m.step(dec(mod, [98,179,229,74,80,209,5]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0, 5), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0, 5) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_d(OLD), 3: pack_d(SRC1), 17: pack_d(SRC2)})
                    m.step(dec(mod, [98,179,229,202,80,209,245]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1, 245), hex(mask))
                for imm in range(16):
                    m = machine(mod, k={2: ALL}, zmm={2: pack_d(OLD), 3: pack_d(SRC1), 17: pack_d(SRC2)})
                    m.step(dec(mod, [98,179,229,74,80,209,imm]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, ALL, 0, imm), imm)
                m = machine(mod, k={7: ALL}, zmm={15: pack_d(OLD), 0: pack_d(SRC1), 31: pack_d(SRC2B)})
                m.step(dec(mod, [98,19,253,207,80,255,0])); self.assertEqual(m.zmm[15], model(SRC1, SRC2B, OLD, ALL, 1, 0))
                m = machine(mod, k={1: 0x55}, zmm={0: pack_d(OLD), 15: pack_d(SRC1), 16: pack_d(SRC2)})
                m.step(dec(mod, [98,179,133,73,80,192,15])); self.assertEqual(m.zmm[0], model(SRC1, SRC2, OLD, 0x55, 0, 15))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack_d(OLD), 5: pack_d(SRC1), 20: pack_d(SRC2B)})
                m.step(dec(mod, [98,51,213,75,80,204,10])); self.assertEqual(m.zmm[9], model(SRC1, SRC2B, OLD, 0xAA, 0, 10))
                m = machine(mod, k={5: ALL}, zmm={8: pack_d(OLD), 14: pack_d(SRC1), 29: pack_d(SRC2)})
                m.step(dec(mod, [98,19,141,205,80,197,6])); self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, ALL, 1, 6))
                m = machine(mod, k={2: ALL}, zmm={3: pack_d(SRC1), 17: pack_d(SRC2)})
                m.step(dec(mod, [98,179,229,74,80,217,5])); self.assertEqual(m.zmm[3], model(SRC1, SRC2, SRC1, ALL, 0, 5))
                m = machine(mod, k={2: 0xAA}, zmm={3: pack_d(SRC1), 17: pack_d(SRC2)})
                m.step(dec(mod, [98,179,229,74,80,217,5])); self.assertEqual(m.zmm[3], model(SRC1, SRC2, SRC1, 0xAA, 0, 5))
    def test_anchors(self):
        for mod in MODULES:
            # imm5 = max, selected sign: plain per-lane max
            m = machine(mod, k={2: ALL}, zmm={2: pack_d(OLD), 3: pack_d(SRC1), 17: pack_d(SRC2)})
            m.step(dec(mod, [98,179,229,74,80,209,5]))
            self.assertEqual(unpack_d(m.zmm[2]), [1.5, 1.0, 4.0, 0.25, 0.75, 1024.0, -3.0, 7.75])
            # imm0 = min, first-source sign
            m = machine(mod, k={2: ALL}, zmm={2: pack_d(OLD), 3: pack_d(SRC1), 17: pack_d(SRC2)})
            m.step(dec(mod, [98,179,229,74,80,209,0]))
            self.assertEqual(unpack_d(m.zmm[2]), [2.0, -2.25, 4.5, -0.125, -0.5, 512.0, -3.5, 7.75])
            # imm10 = absmin, positive sign (clamp magnitude)
            m = machine(mod, k={2: ALL}, zmm={2: pack_d(OLD), 3: pack_d(SRC1), 17: pack_d(SRC2)})
            m.step(dec(mod, [98,179,229,74,80,209,10]))
            self.assertEqual(unpack_d(m.zmm[2]), [1.5, 1.0, 4.0, 0.125, 0.5, 512.0, 3.0, 7.75])
            # imm15 = absmax, negative sign; imm high bits ignored (0xF5 == imm5)
            m = machine(mod, k={2: ALL}, zmm={2: pack_d(OLD), 3: pack_d(SRC1), 17: pack_d(SRC2)})
            m.step(dec(mod, [98,179,229,74,80,209,15]))
            self.assertEqual(unpack_d(m.zmm[2]), [-2.0, -2.25, -4.5, -0.25, -0.75, -1024.0, -3.5, -7.75])
            m = machine(mod, k={2: 0}, zmm={2: pack_d(OLD), 3: pack_d(SRC1), 17: pack_d(SRC2)})
            m.step(dec(mod, [98,179,229,74,80,209,5])); self.assertEqual(m.zmm[2], pack_d(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_d(OLD), 3: pack_d(SRC1), 17: pack_d(SRC2)})
            m.step(dec(mod, [98,179,229,202,80,209,245])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x80}, zmm={2: pack_d(OLD), 3: pack_d(SRC1), 17: pack_d(SRC2)})
            m.step(dec(mod, [98,179,229,74,80,209,5]))
            self.assertEqual(unpack_d(m.zmm[2]), OLD[:7] + [7.75])
    def test_specials(self):
        qnan = 0x7FF8000000000001; nqnan = 0xFFF8000000000002
        snan = 0x7FF4000000000003; nsnan = 0xFFF4000000000004
        # imm0: min, first-source sign
        a_bits = [qnan, bits(-3.0), qnan, snan, bits(1.0), 0x8000000000000000, 0, bits(float("inf"))]
        b_bits = [bits(2.0), nqnan, nqnan, bits(1.0), nsnan, 0, 0x8000000000000000, bits(float("-inf"))]
        expected = [bits(2.0), bits(-3.0), qnan, snan | 1 << 51, nsnan | 1 << 51, 0x8000000000000000, 0, bits(float("inf"))]
        # imm10: absmin, positive sign; magnitude ties, sNaN bypasses sign control
        a2 = [bits(5.0), bits(-5.0), bits(-2.0), bits(2.0), 0x8000000000000000, qnan, nsnan, bits(-7.0)]
        b2 = [bits(-5.0), bits(5.0), bits(3.0), bits(-3.0), 0, bits(-7.0), bits(1.0), snan]
        expected2 = [bits(5.0), bits(5.0), bits(2.0), bits(2.0), 0, bits(7.0), nsnan | 1 << 51, snan | 1 << 51]
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_d(OLD), 3: pack_bits(a_bits), 17: pack_bits(b_bits)})
            m.step(dec(mod, [98,179,229,74,80,209,0]))
            self.assertEqual(unpack_bits(m.zmm[2]), expected)
            m = machine(mod, k={2: ALL}, zmm={2: pack_d(OLD), 3: pack_bits(a2), 17: pack_bits(b2)})
            m.step(dec(mod, [98,179,229,74,80,209,10]))
            self.assertEqual(unpack_bits(m.zmm[2]), expected2)
if __name__ == "__main__": unittest.main()
