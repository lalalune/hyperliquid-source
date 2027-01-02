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
def bits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
def is_nan(b): return b >> 52 & 0x7FF == 0x7FF and b & ((1 << 52) - 1) != 0
def is_snan(b): return is_nan(b) and not b >> 51 & 1
def rng(a_bits, b_bits, imm):
    if is_snan(a_bits): return a_bits | (1 << 51)
    if is_snan(b_bits): return b_bits | (1 << 51)
    if is_nan(a_bits) and is_nan(b_bits): sel = a_bits
    elif is_nan(a_bits): sel = b_bits
    elif is_nan(b_bits): sel = a_bits
    else:
        a = struct.unpack("<d", struct.pack("<Q", a_bits))[0]
        b = struct.unpack("<d", struct.pack("<Q", b_bits))[0]
        mode = imm & 3
        if mode == 0: sel = a_bits if (a < b or (a == b and a_bits >> 63)) else b_bits
        elif mode == 1: sel = a_bits if (a > b or (a == b and not a_bits >> 63)) else b_bits
        elif mode == 2:
            sel = a_bits if abs(a) < abs(b) else b_bits if abs(b) < abs(a) else (a_bits if a_bits >> 63 else b_bits)
        else:
            sel = a_bits if abs(a) > abs(b) else b_bits if abs(b) > abs(a) else (b_bits if a_bits >> 63 else a_bits)
    sm = imm >> 2 & 3
    sign = a_bits >> 63 if sm == 0 else sel >> 63 if sm == 1 else 0 if sm == 2 else 1
    return (sel & ((1 << 63) - 1)) | sign << 63
A = [bits(x) for x in [1.5, -2.5, 0.0, -0.0, float("inf"), -7.25, 3.0, -3.0]]
B = [bits(x) for x in [2.5, -1.5, -0.0, 0.0, 100.0, -7.25, -3.0, 3.0]]
OLD = [bits(x) for x in [10.0, 11.0, 12.0, 13.0, 14.0, 15.0, 16.0, 17.0]]
def model(a, b, old, mask, z, imm):
    return pack([rng(a[i], b[i], imm) if mask >> i & 1 else (0 if z else old[i]) for i in range(8)])
def enc(dest, src1, src2, k, z, imm):
    p0 = ((0 if dest & 8 else 1) << 7) | (1 << 6) | ((0 if src2 & 8 else 1) << 5) | 3
    return [0x62, p0, 0x80 | (((~src1) & 0xF) << 3) | 5, (z << 7) | 0x40 | k, 0x50, 0xC0 | ((dest & 7) << 3) | (src2 & 7), imm]
ALL = 0xFF
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 227, 213, 67, 80, 228, 10], 20, ('x', 4), 5459), ([98, 227, 213, 195, 80, 228, 10], 20, ('x', 4), 5467), ([98, 227, 253, 65, 80, 192, 0], 16, ('x', 0), 257), ([98, 67, 133, 199, 80, 255, 255], 31, ('x', 15), 131071), ([98, 67, 149, 69, 80, 201, 5], 25, ('x', 9), 3029), ([98, 195, 245, 66, 80, 214, 15], 18, ('x', 14), 7954), ([98, 195, 141, 198, 80, 251, 9], 23, ('x', 11), 5102), ([98, 99, 229, 68, 80, 218, 12], 27, ('x', 2), 6452), ([98, 227, 189, 195, 80, 207, 3], 17, ('x', 7), 1931), ([98, 67, 253, 65, 80, 240, 14], 30, ('x', 8), 7425), ([98, 195, 157, 71, 80, 221, 1], 19, ('x', 13), 967), ([98, 99, 205, 194, 80, 229, 245], 28, ('x', 5), 125802)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vrangepd", ("x", a), b, 8, cc, 7))
                base = enc(20, 21, 4, 3, 0, 0x0a)
                bad = []
                for idx, val in [(1, 0xA3), (1, 0xF3), (1, 0xE1), (1, 0xE2), (1, 0xE0), (1, 0xEB), (2, 0x55), (2, 0xD1), (2, 0xD4), (2, 0xD6), (2, 0xD7), (3, 0x03), (3, 0x23), (3, 0x63), (3, 0x53), (3, 0x4B), (3, 0x40), (4, 0x51), (4, 0x4F), (5, 0xA4), (5, 0x64), (5, 0x24)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in range(16):
                    for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 1, 1 << 7]:
                        for z in [0, 1]:
                            m = machine(mod, k={3: mask}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
                            m.step(dec(mod, enc(20, 21, 4, 3, z, imm)))
                            self.assertEqual(m.zmm[20], model(A, B, OLD, mask, z, imm), (imm, hex(mask), z))
                            self.assertEqual(m.xmm[20], model(A, B, OLD, mask, z, imm) & ((1 << 128) - 1))
                # imm8 high bits ignored
                m = machine(mod, k={3: ALL}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
                m.step(dec(mod, enc(20, 21, 4, 3, 0, 0xFA)))
                self.assertEqual(m.zmm[20], model(A, B, OLD, ALL, 0, 0x0A))
                # dest aliasing src1, and extremes
                m = machine(mod, k={7: ALL}, zmm={31: pack(A), 15: pack(B)})
                m.step(dec(mod, enc(31, 31, 15, 7, 1, 0x0F)))
                self.assertEqual(m.zmm[31], model(A, B, A, ALL, 1, 0x0F))
                m = machine(mod, k={1: 0x55}, zmm={30: pack(OLD), 16: pack(A), 8: pack(B)})
                m.step(dec(mod, enc(30, 16, 8, 1, 0, 0x05)))
                self.assertEqual(m.zmm[30], model(A, B, OLD, 0x55, 0, 0x05))
    def test_specials_and_anchors(self):
        qnan = 0x7FF8000000000001; qnan2 = 0xFFF8000000000002
        snan = 0x7FF0000000000001; snan2 = 0xFFF4000000000000
        specials = [(qnan, bits(2.0)), (bits(2.0), qnan), (qnan, qnan2), (snan, bits(2.0)), (bits(2.0), snan2), (snan, qnan), (bits(-0.0), bits(0.0)), (bits(float("-inf")), bits(1.0))]
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0, 5, 0x0A, 0x0F]:
                    a = [x for x, y in specials]; b = [y for x, y in specials]
                    m = machine(mod, k={3: ALL}, zmm={20: pack(OLD), 21: pack(a), 4: pack(b)})
                    m.step(dec(mod, enc(20, 21, 4, 3, 0, imm)))
                    self.assertEqual(m.zmm[20], model(a, b, OLD, ALL, 0, imm), imm)
                # anchors: imm0 min src1-sign, imm5 max selected-sign, imm0x0a absmin positive, imm0x0f absmax negative
                m = machine(mod, k={3: ALL}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
                m.step(dec(mod, enc(20, 21, 4, 3, 0, 0)))
                lanes = [(m.zmm[20] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
                self.assertEqual(lanes[0], bits(1.5)); self.assertEqual(lanes[2], bits(0.0))  # min magnitude 0, sign from src1 (+0)
                m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
                m.step(dec(mod, enc(20, 21, 4, 3, 0, 0x0A))); self.assertEqual(m.zmm[20], pack(OLD))
                m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
                m.step(dec(mod, enc(20, 21, 4, 3, 1, 0x0A))); self.assertEqual(m.zmm[20], 0)
                m = machine(mod, k={3: 0x80}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
                m.step(dec(mod, enc(20, 21, 4, 3, 1, 0x0F)))
                self.assertEqual(m.zmm[20] & ((1 << 448) - 1), 0)
                self.assertEqual((m.zmm[20] >> 448) & 0xFFFFFFFFFFFFFFFF, rng(A[7], B[7], 0x0F))
if __name__ == "__main__": unittest.main()
