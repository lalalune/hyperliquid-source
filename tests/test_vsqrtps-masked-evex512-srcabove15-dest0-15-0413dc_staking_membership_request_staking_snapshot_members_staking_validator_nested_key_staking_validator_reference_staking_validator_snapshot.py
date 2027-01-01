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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
SRC = [0, 1065353216, 1082130432, 1091567616, 1098907648, 1103626240, 1108344832, 1111752704, 1115684864, 1117913088, 1120403456, 1123155968, 1125122048, 1126760448, 1128529920, 1130430464]
OLD = [3221225472, 3221225473, 3221225474, 3221225475, 3221225476, 3221225477, 3221225478, 3221225479, 3221225480, 3221225481, 3221225482, 3221225483, 3221225484, 3221225485, 3221225486, 3221225487]
def model(src, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            bits = src[lane] & ((1 << 32) - 1)
            val = struct.unpack("<f", struct.pack("<I", bits))[0]
            if math.isnan(val): out.append(bits | 0x00400000)
            elif val < 0: out.append(0xFFC00000)
            elif val == 0 or math.isinf(val): out.append(bits)
            else: out.append(struct.unpack("<I", struct.pack("<f", math.sqrt(val)))[0])
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 32) - 1))
    return pack(out)
class MaskedReg512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 124, 74, 81, 209], 2, ('x', 17), 2, 6), ([98, 177, 124, 74, 81, 210], 2, ('x', 18), 2, 6), ([98, 177, 124, 202, 81, 209], 2, ('x', 17), 10, 6), ([98, 17, 124, 207, 81, 255], 15, ('x', 31), 15, 6), ([98, 177, 124, 73, 81, 192], 0, ('x', 16), 1, 6), ([98, 49, 124, 75, 81, 204], 9, ('x', 20), 3, 6), ([98, 17, 124, 205, 81, 197], 8, ('x', 29), 13, 6), ([98, 177, 124, 78, 81, 251], 7, ('x', 19), 6, 6), ([98, 177, 124, 76, 81, 221], 3, ('x', 21), 4, 6), ([98, 49, 124, 74, 81, 230], 12, ('x', 22), 2, 6), ([98, 177, 124, 73, 81, 201], 1, ('x', 17), 1, 6), ([98, 145, 124, 73, 81, 232], 5, ('x', 24), 1, 6), ([98, 49, 124, 79, 81, 208], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vsqrtps", ("x", a), b, 16, cc, size))
                base = [98, 177, 124, 74, 81, 209]
                bad = []
                for idx, val in [(1, 178), (1, 179), (1, 176), (1, 161), (1, 241), (2, 244), (2, 125), (2, 126), (2, 127), (2, 116), (2, 252), (2, 60), (3, 2), (3, 34), (3, 98), (3, 82), (3, 66), (3, 72), (3, 10), (4, 80), (4, 82), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 124, 74, 81, 209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 124, 202, 81, 209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 65535}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 17, 124, 207, 81, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 65535, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 177, 124, 73, 81, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 49, 124, 75, 81, 204]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 65535}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 17, 124, 205, 81, 197]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 65535, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 124, 74, 81, 209]))
            lanes = [struct.unpack("<f", struct.pack("<I", (m.zmm[2] >> (32 * i)) & ((1 << 32) - 1)))[0] for i in range(16)]
            self.assertEqual(lanes, [float(i) for i in range(16)])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 124, 74, 81, 209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 124, 202, 81, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 32768}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 124, 74, 81, 209]))
            self.assertEqual(struct.unpack("<f", struct.pack("<I", (m.zmm[2] >> 480) & ((1 << 32) - 1)))[0], 15.0)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
            special = [0x00000000, 0x80000000, 0x7F800000, 0xFF800000, 0xBF800000, 0x7FC00000] + SRC[6:]
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 17: pack(special)})
            m.step(dec(mod, [98, 177, 124, 74, 81, 209]))
            got = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(6)]
            self.assertEqual(got, [0x00000000, 0x80000000, 0x7F800000, 0xFFC00000, 0xFFC00000, 0x7FC00000])
if __name__ == "__main__": unittest.main()
