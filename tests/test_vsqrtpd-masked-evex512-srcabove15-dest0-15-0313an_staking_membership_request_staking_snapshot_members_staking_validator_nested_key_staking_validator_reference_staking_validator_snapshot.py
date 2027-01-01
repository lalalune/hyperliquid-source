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
def fbits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
SRC = [fbits(x) for x in [0.0, 1.0, 4.0, 9.0, 16.0, 2.0, 0.25, 100.0]]
OLD = [0xA000000000000000 + i for i in range(8)]
def sqrt_bits(bits):
    exp = (bits >> 52) & 0x7FF; frac = bits & ((1 << 52) - 1)
    if exp == 0x7FF and frac: return bits | (1 << 51)
    if bits >> 63 and (exp or frac): return 0xFFF8000000000000
    if exp == 0x7FF or (not exp and not frac): return bits
    return fbits(math.sqrt(struct.unpack("<d", struct.pack("<Q", bits))[0]))
def model(src, old, mask, z):
    return pack([sqrt_bits(src[lane]) if mask >> lane & 1 else (0 if z else old[lane]) for lane in range(8)])
class MaskedReg512SrcAbove15Dest0_15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 253, 75, 81, 209], 2, ('x', 17), 3, 6), ([98, 177, 253, 203, 81, 209], 2, ('x', 17), 11, 6), ([98, 17, 253, 207, 81, 255], 15, ('x', 31), 15, 6), ([98, 177, 253, 73, 81, 192], 0, ('x', 16), 1, 6), ([98, 49, 253, 75, 81, 204], 9, ('x', 20), 3, 6), ([98, 17, 253, 205, 81, 197], 8, ('x', 29), 13, 6), ([98, 177, 253, 78, 81, 251], 7, ('x', 19), 6, 6), ([98, 177, 253, 76, 81, 221], 3, ('x', 21), 4, 6), ([98, 49, 253, 74, 81, 230], 12, ('x', 22), 2, 6), ([98, 177, 253, 73, 81, 201], 1, ('x', 17), 1, 6), ([98, 145, 253, 73, 81, 232], 5, ('x', 24), 1, 6), ([98, 49, 253, 79, 81, 208], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vsqrtpd", ("x", a), b, 8, cc, size))
                base = [98, 177, 253, 75, 81, 209]
                bad = []
                for idx, val in [(1, 161), (1, 241), (1, 178), (1, 176), (1, 179), (2, 125), (2, 245), (2, 249), (2, 252), (2, 254), (2, 255), (3, 11), (3, 43), (3, 91), (3, 67), (3, 72), (4, 80), (4, 82), (4, 0), (5, 145), (5, 81), (5, 17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={3: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 253, 75, 81, 209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 253, 203, 81, 209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 255}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 17, 253, 207, 81, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 255, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 177, 253, 73, 81, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 49, 253, 75, 81, 204]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAA, 0))
                m = machine(mod, k={5: 0x0F}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 17, 253, 205, 81, 197]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 0x0F, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: 255}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 253, 75, 81, 209]))
            self.assertEqual([m.zmm[2] >> (64 * i) & 0xFFFFFFFFFFFFFFFF for i in range(8)],
                             [fbits(x) for x in [0.0, 1.0, 2.0, 3.0, 4.0, math.sqrt(2.0), 0.5, 10.0]])
            self.assertEqual(m.zmm[2] >> (64 * 5) & 0xFFFFFFFFFFFFFFFF, 0x3FF6A09E667F3BCD)
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 253, 75, 81, 209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 253, 203, 81, 209])); self.assertEqual(m.zmm[2], 0)
            # specials: -0 stays -0, -4 and -inf give indefinite QNaN,
            # +inf stays +inf, SNaN is quieted, QNaN payload preserved
            special = [0x8000000000000000, fbits(-4.0), 0xFFF0000000000000, 0x7FF0000000000000,
                       0x7FF4000000000001, 0xFFF8000000000005, fbits(0.0), fbits(6.25)]
            m = machine(mod, k={3: 255}, zmm={2: pack(OLD), 17: pack(special)})
            m.step(dec(mod, [98, 177, 253, 75, 81, 209]))
            self.assertEqual([m.zmm[2] >> (64 * i) & 0xFFFFFFFFFFFFFFFF for i in range(8)],
                             [0x8000000000000000, 0xFFF8000000000000, 0xFFF8000000000000, 0x7FF0000000000000,
                              0x7FFC000000000001, 0xFFF8000000000005, 0, fbits(2.5)])
            m = machine(mod, k={3: 0x40}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 253, 203, 81, 209]))
            self.assertEqual(m.zmm[2], fbits(0.5) << 384)
if __name__ == "__main__": unittest.main()
