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
def f32bits(x): return struct.unpack("<I", struct.pack("<f", x))[0]
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
SRCF = [1.0, 4.0, 16.0, 0.25, 2.0, 8.0, 0.5, 64.0, 256.0, 1024.0, 0.0625, 9.0, 25.0, 36.0, 49.0, 81.0]
SRC = [f32bits(x) for x in SRCF]
OLD = [0xC0000000 + i for i in range(16)]
def approx(bits):
    sign, exp, frac = bits >> 31 & 1, bits >> 23 & 0xFF, bits & 0x7FFFFF
    if exp == 0xFF and frac: return bits | 0x400000
    if exp == 0xFF: return 0xFFC00000 if sign else 0
    if exp == 0 and frac == 0: return 0xFF800000 if sign else 0x7F800000
    if sign: return 0xFFC00000
    return f32bits(1.0 / math.sqrt(struct.unpack("<f", struct.pack("<I", bits))[0]))
def model(src, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(approx(src[lane]))
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 32) - 1))
    return pack(out)
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 125, 74, 78, 209], 2, ('x', 17), 2, 6), ([98, 178, 125, 202, 78, 209], 2, ('x', 17), 10, 6), ([98, 18, 125, 207, 78, 255], 15, ('x', 31), 15, 6), ([98, 178, 125, 73, 78, 192], 0, ('x', 16), 1, 6), ([98, 50, 125, 75, 78, 204], 9, ('x', 20), 3, 6), ([98, 18, 125, 205, 78, 197], 8, ('x', 29), 13, 6), ([98, 178, 125, 78, 78, 251], 7, ('x', 19), 6, 6), ([98, 178, 125, 76, 78, 221], 3, ('x', 21), 4, 6), ([98, 50, 125, 74, 78, 230], 12, ('x', 22), 2, 6), ([98, 178, 125, 73, 78, 201], 1, ('x', 17), 1, 6), ([98, 146, 125, 73, 78, 232], 5, ('x', 24), 1, 6), ([98, 50, 125, 79, 78, 208], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vrsqrt14ps", ("x", a), b, 16, cc, size))
                base = [98, 178, 125, 74, 78, 209]
                bad = []
                for idx, val in [(1, 242), (1, 162), (1, 177), (1, 179), (1, 176), (1, 182), (2, 253), (2, 124), (2, 126), (2, 121), (2, 117), (3, 90), (3, 42), (3, 10), (3, 106), (3, 66), (3, 72), (4, 77), (4, 79), (4, 0), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 178, 125, 74, 78, 209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 178, 125, 202, 78, 209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 65535}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 18, 125, 207, 78, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 65535, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 178, 125, 73, 78, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 50, 125, 75, 78, 204]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 65535}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 18, 125, 205, 78, 197]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 65535, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 74, 78, 209]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes[:4], [f32bits(1.0), f32bits(0.5), f32bits(0.25), f32bits(2.0)])
            self.assertEqual(lanes[7], f32bits(0.125))
            self.assertEqual(m.zmm[2], model(SRC, OLD, 65535, 0))
            special = [0, 0x80000000, 0x7F800000, 0xFF800000, f32bits(-4.0), 0x7FC00000, 0x7F800001] + SRC[7:]
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 17: pack(special)})
            m.step(dec(mod, [98, 178, 125, 74, 78, 209]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes[:7], [0x7F800000, 0xFF800000, 0, 0xFFC00000, 0xFFC00000, 0x7FC00000, 0x7FC00001])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 74, 78, 209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 202, 78, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 32768}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 74, 78, 209]))
            self.assertEqual((m.zmm[2] >> 480) & ((1 << 32) - 1), approx(SRC[15]))
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
