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
def pack_src(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC1 = [0, 4611235658464650854, 13834607695319426662, 4683220299150161609, 4751297606873776128, 4751297606875873280, 13829653735729319117, 4748581863623019725]
SRC2 = [0, 4611235658464650854, 13834607695319426662, 4683220299150161609, 4751297606873776128, 4751297606875873280, 13829653735729319117, 4748581863623019725]
OLD = [3221225472, 3221225473, 3221225474, 3221225475, 3221225476, 3221225477, 3221225478, 3221225479]
UPPER = 0xA5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5 << 256
def f64(v): return struct.unpack("<Q", struct.pack("<d", v))[0]
SPECIAL = [f64(v) for v in [float("inf"), float("-inf"), float("nan"), -0.0, 5e-324, -0.9, 4294967295.9, -1.0]]
def trunc_u(b):
    v = struct.unpack("<d", struct.pack("<Q", b))[0]
    if math.isnan(v) or math.isinf(v): return 1 << 31
    t = math.trunc(v)
    if t < 0 or t > 0xFFFFFFFF: return 1 << 31
    return t
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(8):
        computed = trunc_u(s1[lane])
        if mask >> lane & 1: out.append(computed)
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 32) - 1))
    return pack(out)
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 252, 74, 120, 209], 2, ('x', 17), 2, 6), ([98, 177, 252, 202, 120, 209], 2, ('x', 17), 10, 6), ([98, 17, 252, 207, 120, 255], 15, ('x', 31), 15, 6), ([98, 177, 252, 73, 120, 192], 0, ('x', 16), 1, 6), ([98, 49, 252, 75, 120, 204], 9, ('x', 20), 3, 6), ([98, 17, 252, 205, 120, 197], 8, ('x', 29), 13, 6), ([98, 177, 252, 78, 120, 251], 7, ('x', 19), 6, 6), ([98, 177, 252, 76, 120, 221], 3, ('x', 21), 4, 6), ([98, 49, 252, 74, 120, 230], 12, ('x', 22), 2, 6), ([98, 177, 252, 73, 120, 201], 1, ('x', 17), 1, 6), ([98, 145, 252, 73, 120, 232], 5, ('x', 24), 1, 6), ([98, 49, 252, 79, 120, 208], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcvttpd2udq", ("x", a), b, 8, cc, size))
                base = [98, 177, 252, 74, 120, 209]
                bad = []
                for idx, val in [(1, 178), (1, 176), (1, 179), (1, 241), (1, 161), (1, 185), (2, 124), (2, 253), (2, 254), (2, 255), (2, 244), (2, 248), (3, 106), (3, 42), (3, 10), (3, 90), (3, 66), (3, 72), (4, 121), (4, 122), (4, 45), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | UPPER, 17: pack_src(SRC1), 18: pack_src(SRC2)})
                    m.step(dec(mod, [98, 177, 252, 74, 120, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | UPPER, 17: pack_src(SRC1), 18: pack_src(SRC2)})
                    m.step(dec(mod, [98, 177, 252, 202, 120, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 255}, zmm={15: pack(OLD) | UPPER, 31: pack_src(SRC1)})
                m.step(dec(mod, [98, 17, 252, 207, 120, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 255, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD) | UPPER, 16: pack_src(SRC1)})
                m.step(dec(mod, [98, 177, 252, 73, 120, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD) | UPPER, 29: pack_src(SRC1), 20: pack_src(SRC2)})
                m.step(dec(mod, [98, 49, 252, 75, 120, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xAA, 0))
                m = machine(mod, k={5: 255}, zmm={8: pack(OLD) | UPPER, 20: pack_src(SRC1), 29: pack_src(SRC2)})
                m.step(dec(mod, [98, 17, 252, 205, 120, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 255, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD) | UPPER, 17: pack_src(SRC1), 18: pack_src(SRC2)})
            m.step(dec(mod, [98, 177, 252, 74, 120, 209]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(8)]
            self.assertEqual(lanes, [0, 1, 1 << 31, 123456, 0xFFFFFFFF, 1 << 31, 0, 3000000000])
            self.assertEqual(m.zmm[2] >> 256, 0)
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 255, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD) | UPPER, 17: pack_src(SRC1), 18: pack_src(SRC2)})
            m.step(dec(mod, [98, 177, 252, 74, 120, 209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD) | UPPER, 17: pack_src(SRC1), 18: pack_src(SRC2)})
            m.step(dec(mod, [98, 177, 252, 202, 120, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 128}, zmm={2: pack(OLD) | UPPER, 17: pack_src(SRC1), 18: pack_src(SRC2)})
            m.step(dec(mod, [98, 177, 252, 74, 120, 209]))
            self.assertEqual((m.zmm[2] >> 224) & ((1 << 32) - 1), 3000000000)
            self.assertEqual(m.zmm[2] & ((1 << 224) - 1), pack(OLD) & ((1 << 224) - 1))
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD) | UPPER, 17: pack_src(SPECIAL)})
            m.step(dec(mod, [98, 177, 252, 74, 120, 209]))
            self.assertEqual([(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(8)], [1 << 31, 1 << 31, 1 << 31, 0, 0, 0, 0xFFFFFFFF, 1 << 31])
            self.assertEqual(m.zmm[2], model(SPECIAL, SPECIAL, OLD, 255, 0))
if __name__ == "__main__": unittest.main()
