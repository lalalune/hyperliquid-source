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
def pack32(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
def fbits(x): return struct.unpack("<I", struct.pack("<f", x))[0]
SRC = [0x00000000, 0x80000000, 0x7F800000, 0xFF800000, 0x7FC00000, fbits(1.0), fbits(2.0), fbits(0.5), fbits(-8.0), 0x00000001, 0x007FFFFF, 0x00800000, 0x7F7FFFFF, fbits(3.0), fbits(0.75), fbits(1024.0)]
OLD = [0xA0000000 + i for i in range(16)]
def lane_model(bits):
    exp_field = (bits >> 23) & 0xFF
    if exp_field == 0xFF: return 0x7F800000
    if exp_field == 0 and (bits & 0x7FFFFF) == 0: return 0xFF800000
    val = struct.unpack("<f", struct.pack("<I", bits))[0]
    return fbits(float(math.frexp(abs(val))[1] - 1))
def model(src, old, mask, z):
    return pack32([lane_model(src[i]) if mask >> i & 1 else (0 if z else old[i]) for i in range(16)])
ALL = (1 << 16) - 1
class MaskedReg512DestAbove15SrcLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 226, 125, 75, 66, 228], 20, ('x', 4), 3), ([98, 226, 125, 203, 66, 228], 20, ('x', 4), 11), ([98, 226, 125, 73, 66, 192], 16, ('x', 0), 1), ([98, 66, 125, 207, 66, 255], 31, ('x', 15), 15), ([98, 66, 125, 77, 66, 201], 25, ('x', 9), 5), ([98, 194, 125, 202, 66, 214], 18, ('x', 14), 10), ([98, 194, 125, 78, 66, 251], 23, ('x', 11), 6), ([98, 98, 125, 76, 66, 218], 27, ('x', 2), 4), ([98, 226, 125, 75, 66, 207], 17, ('x', 7), 3), ([98, 66, 125, 73, 66, 240], 30, ('x', 8), 1), ([98, 194, 125, 79, 66, 221], 19, ('x', 13), 7), ([98, 98, 125, 74, 66, 229], 28, ('x', 5), 2)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vgetexpps", ("x", a), b, 64, cc, 6))
                base = [98, 226, 125, 75, 66, 228]
                bad = []
                for idx, val in [(1,242),(1,162),(1,225),(1,227),(1,234),(2,253),(2,117),(2,121),(2,124),(2,126),(3,72),(3,91),(3,11),(3,43),(3,67),(4,67),(4,65),(4,56),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x0F0F, 0xF0F0, 1, 1 << 15, 0x1234]:
                    m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 4: pack32(SRC)})
                    m.step(dec(mod, [98, 226, 125, 75, 66, 228]))
                    self.assertEqual(m.zmm[20], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 4: pack32(SRC)})
                    m.step(dec(mod, [98, 226, 125, 203, 66, 228]))
                    self.assertEqual(m.zmm[20], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack32(OLD), 15: pack32(SRC)})
                m.step(dec(mod, [98, 66, 125, 207, 66, 255])); self.assertEqual(m.zmm[31], model(SRC, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack32(OLD), 0: pack32(SRC)})
                m.step(dec(mod, [98, 226, 125, 73, 66, 192])); self.assertEqual(m.zmm[16], model(SRC, OLD, 0x5555, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack32(OLD), 4: pack32(SRC)})
            m.step(dec(mod, [98, 226, 125, 75, 66, 228]))
            lanes = [(m.zmm[20] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes[0], 0xFF800000); self.assertEqual(lanes[1], 0xFF800000)
            self.assertEqual(lanes[2], 0x7F800000); self.assertEqual(lanes[4], 0x7F800000)
            self.assertEqual(lanes[5], fbits(0.0)); self.assertEqual(lanes[6], fbits(1.0))
            self.assertEqual(lanes[7], fbits(-1.0)); self.assertEqual(lanes[8], fbits(3.0))
            self.assertEqual(lanes[9], fbits(-149.0)); self.assertEqual(lanes[10], fbits(-127.0))
            self.assertEqual(lanes[11], fbits(-126.0)); self.assertEqual(lanes[12], fbits(127.0))
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 4: pack32(SRC)})
            m.step(dec(mod, [98, 226, 125, 75, 66, 228])); self.assertEqual(m.zmm[20], pack32(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 4: pack32(SRC)})
            m.step(dec(mod, [98, 226, 125, 203, 66, 228])); self.assertEqual(m.zmm[20], 0)
if __name__ == "__main__": unittest.main()
