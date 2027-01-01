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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
def dbits(v): return struct.unpack("<Q", struct.pack("<d", v))[0]
SRC1F = [8.0, 1.0, 7.0, 2.0, 6.0, 3.0, 5.0, 4.0]
SRC2F = [1.5, 9.0, 2.5, 10.0, 3.5, 11.0, 4.5, 12.0]
OLDF = [100.0, 101.0, 102.0, 103.0, 104.0, 105.0, 106.0, 107.0]
SRC1 = [dbits(v) for v in SRC1F]
SRC2 = [dbits(v) for v in SRC2F]
OLD = [dbits(v) for v in OLDF]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(8):
        a = struct.unpack("<d", struct.pack("<Q", s1[lane]))[0]
        b = struct.unpack("<d", struct.pack("<Q", s2[lane]))[0]
        computed = s1[lane] if a < b else s2[lane]
        if mask >> lane & 1: out.append(computed)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 245, 66, 93, 210], 2, ('x', 18), 274, 6), ([98, 177, 245, 194, 93, 210], 2, ('x', 18), 282, 6), ([98, 17, 133, 199, 93, 255], 15, ('x', 31), 511, 6), ([98, 177, 253, 65, 93, 192], 0, ('x', 16), 257, 6), ([98, 49, 149, 67, 93, 204], 9, ('x', 20), 467, 6), ([98, 17, 221, 197, 93, 197], 8, ('x', 29), 333, 6), ([98, 177, 157, 70, 93, 251], 7, ('x', 19), 454, 6), ([98, 177, 141, 68, 93, 221], 3, ('x', 21), 484, 6), ([98, 49, 229, 66, 93, 230], 12, ('x', 22), 306, 6), ([98, 177, 245, 65, 93, 201], 1, ('x', 17), 273, 6), ([98, 145, 189, 65, 93, 232], 5, ('x', 24), 385, 6), ([98, 49, 133, 71, 93, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vminpd", ("x", a), b, 8, cc, size))
                base = [98, 177, 245, 66, 93, 210]
                bad = []
                for idx, val in [(1, 241), (1, 161), (1, 178), (1, 179), (1, 176), (2, 117), (2, 244), (2, 246), (2, 247), (2, 241), (3, 2), (3, 34), (3, 98), (3, 82), (3, 74), (3, 64), (4, 20), (4, 42), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 245, 66, 93, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 245, 194, 93, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 255}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 133, 199, 93, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 255, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 16: pack(SRC1)})
                m.step(dec(mod, [98, 177, 253, 65, 93, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 149, 67, 93, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xAA, 0))
                m = machine(mod, k={5: 255}, zmm={8: pack(OLD), 20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 17, 221, 197, 93, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 255, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 66, 93, 210]))
            lanes = [struct.unpack("<d", struct.pack("<Q", (m.zmm[2] >> (64 * i)) & ((1 << 64) - 1)))[0] for i in range(8)]
            self.assertEqual(lanes, [1.5, 1.0, 2.5, 2.0, 3.5, 3.0, 4.5, 4.0])
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 255, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 66, 93, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 194, 93, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 128}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 66, 93, 210]))
            self.assertEqual(struct.unpack("<d", struct.pack("<Q", (m.zmm[2] >> 448) & ((1 << 64) - 1)))[0], 4.0)
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
            nan = 0x7FF8000000000001
            s1 = [nan, dbits(1.0), dbits(0.0), dbits(-0.0)] + SRC1[4:]
            s2 = [dbits(2.0), nan, dbits(-0.0), dbits(0.0)] + SRC2[4:]
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 17: pack(s1), 18: pack(s2)})
            m.step(dec(mod, [98, 177, 245, 66, 93, 210]))
            got = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(4)]
            self.assertEqual(got, [dbits(2.0), nan, dbits(-0.0), dbits(0.0)])
if __name__ == "__main__": unittest.main()
