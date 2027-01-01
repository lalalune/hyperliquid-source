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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
SRC1 = [5, 65535, 32768, 14253, 18913, 23573, 28233, 32893, 5, 65535, 32768, 51533, 56193, 60853, 65513, 4637, 5, 65535, 32768, 23277, 27937, 32597, 37257, 41917, 5, 65535, 32768, 60557, 65217, 4341, 9001, 13661]
SRC2 = [9, 1, 32769, 11572, 15427, 19282, 23137, 26992, 9, 1, 32769, 42412, 46267, 50122, 53977, 57832, 9, 1, 32769, 7716, 11571, 15426, 19281, 23136, 9, 1, 32769, 38556, 42411, 46266, 50121, 53976]
OLD = [40960, 40961, 40962, 40963, 40964, 40965, 40966, 40967, 40968, 40969, 40970, 40971, 40972, 40973, 40974, 40975, 40976, 40977, 40978, 40979, 40980, 40981, 40982, 40983, 40984, 40985, 40986, 40987, 40988, 40989, 40990, 40991]
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            out.append(src1[lane] - src2[lane] if src1[lane] >= src2[lane] else 0)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 66, 217, 210], 2, ('x', 18), 274, 6), ([98, 177, 117, 194, 217, 210], 2, ('x', 18), 282, 6), ([98, 17, 5, 199, 217, 255], 15, ('x', 31), 511, 6), ([98, 177, 125, 65, 217, 192], 0, ('x', 16), 257, 6), ([98, 49, 21, 67, 217, 204], 9, ('x', 20), 467, 6), ([98, 17, 93, 197, 217, 197], 8, ('x', 29), 333, 6), ([98, 177, 29, 70, 217, 251], 7, ('x', 19), 454, 6), ([98, 177, 13, 68, 217, 221], 3, ('x', 21), 484, 6), ([98, 49, 101, 66, 217, 230], 12, ('x', 22), 306, 6), ([98, 177, 117, 65, 217, 201], 1, ('x', 17), 273, 6), ([98, 145, 61, 65, 217, 232], 5, ('x', 24), 385, 6), ([98, 49, 5, 71, 217, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsubusw", ("x", a), b, 64, cc, size))
                base = [98, 177, 117, 66, 217, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 216), (4, 218), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 255, 4278255360, 2309737967]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 66, 217, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 194, 217, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: (1<<32)-1}, zmm={31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 5, 199, 217, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, (1<<32)-1, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={16: pack(SRC2)})
                m.step(dec(mod, [98, 177, 125, 65, 217, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, [0] * 32, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 21, 67, 217, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, [0] * 32, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: (1<<32)-1}, zmm={20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 17, 93, 197, 217, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, (1<<32)-1, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAAAAAAAA}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 217, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, 0xFFFE)
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFF, OLD[2])
            m = machine(mod, k={2: (1<<32)-1}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 217, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, 0)
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, 0xFFFE)
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, SRC1[31]-SRC2[31] if SRC1[31]>=SRC2[31] else 0)
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, (1<<32)-1, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 217, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 194, 217, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1<<31}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 217, 210]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, SRC1[31]-SRC2[31] if SRC1[31]>=SRC2[31] else 0)
            self.assertEqual(m.zmm[2] & ((1<<496)-1), pack(OLD) & ((1<<496)-1))
if __name__ == "__main__": unittest.main()
