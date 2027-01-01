import sys, unittest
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
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
def pack64(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC = [1311768467463790320, 18446744069414584320, 8589934591, 0, 9223372039002259455, 16045690984503098046, 2147483648, 9223372036854775807]
OLD = [286331153, 572662306, 858993459, 1145324612, 1431655765, 1717986918, 2004318071, 2290649224]
def model(src, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(src[lane] & ((1 << 32) - 1))
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 32) - 1))
    return pack32(out)
class MaskedTrunc512SrcAbove15DestYmm0To15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 126, 74, 53, 210], 2, ('x', 18), 2, 6), ([98, 226, 126, 202, 53, 210], 2, ('x', 18), 10, 6), ([98, 66, 126, 207, 53, 255], 15, ('x', 31), 15, 6), ([98, 226, 126, 73, 53, 192], 0, ('x', 16), 1, 6), ([98, 194, 126, 75, 53, 225], 9, ('x', 20), 3, 6), ([98, 66, 126, 205, 53, 232], 8, ('x', 29), 13, 6), ([98, 226, 126, 78, 53, 223], 7, ('x', 19), 6, 6), ([98, 226, 126, 76, 53, 235], 3, ('x', 21), 4, 6), ([98, 194, 126, 74, 53, 244], 12, ('x', 22), 2, 6), ([98, 226, 126, 73, 53, 201], 1, ('x', 17), 1, 6), ([98, 98, 126, 77, 53, 197], 5, ('x', 24), 5, 6), ([98, 66, 126, 75, 53, 250], 10, ('x', 31), 3, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovqd", ("x", a), b, 8, cc, size))
                base = [98, 226, 126, 74, 53, 210]
                bad = []
                for idx, val in [(1, 162), (1, 242), (1, 225), (1, 227), (1, 224), (1, 230), (1, 234), (2, 254), (2, 118), (2, 125), (2, 127), (2, 124), (2, 114), (3, 10), (3, 42), (3, 106), (3, 90), (3, 66), (3, 72), (4, 52), (4, 54), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    old_full = pack32(OLD) | (((1 << 256) - 1) << 256)
                    m = machine(mod, k={2: mask}, zmm={2: old_full, 18: pack64(SRC)})
                    m.step(dec(mod, [98, 226, 126, 74, 53, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: old_full, 18: pack64(SRC)})
                    m.step(dec(mod, [98, 226, 126, 202, 53, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 255}, zmm={15: pack32(OLD) | (((1 << 256) - 1) << 256), 31: pack64(SRC)})
                m.step(dec(mod, [98, 66, 126, 207, 53, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 255, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack32(OLD), 16: pack64(SRC)})
                m.step(dec(mod, [98, 226, 126, 73, 53, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack32(OLD), 20: pack64(SRC)})
                m.step(dec(mod, [98, 194, 126, 75, 53, 225]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAA, 0))
                m = machine(mod, k={5: 255}, zmm={8: pack32(OLD), 29: pack64(SRC)})
                m.step(dec(mod, [98, 66, 126, 205, 53, 232]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 255, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 255}, zmm={2: pack32(OLD) | (((1 << 256) - 1) << 256), 18: pack64(SRC)})
            m.step(dec(mod, [98, 226, 126, 74, 53, 210]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(8)]
            self.assertEqual(lanes, [0x9ABCDEF0, 0, 0xFFFFFFFF, 0, 0x7FFFFFFF, 0xCAFEBABE, 0x80000000, 0xFFFFFFFF])
            self.assertEqual(m.zmm[2] >> 256, 0)
            m = machine(mod, k={2: 0}, zmm={2: pack32(OLD) | (((1 << 256) - 1) << 256), 18: pack64(SRC)})
            m.step(dec(mod, [98, 226, 126, 74, 53, 210])); self.assertEqual(m.zmm[2], pack32(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack32(OLD) | (((1 << 256) - 1) << 256), 18: pack64(SRC)})
            m.step(dec(mod, [98, 226, 126, 202, 53, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 128}, zmm={2: pack32(OLD), 18: pack64(SRC)})
            m.step(dec(mod, [98, 226, 126, 74, 53, 210]))
            self.assertEqual((m.zmm[2] >> 224) & ((1 << 32) - 1), 0xFFFFFFFF)
            self.assertEqual(m.zmm[2] & ((1 << 224) - 1), pack32(OLD) & ((1 << 224) - 1))
if __name__ == "__main__": unittest.main()
