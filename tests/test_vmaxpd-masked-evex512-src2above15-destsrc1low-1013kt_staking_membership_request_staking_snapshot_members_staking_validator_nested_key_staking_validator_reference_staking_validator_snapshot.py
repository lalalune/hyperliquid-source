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
def bits(v): return struct.unpack("<Q", struct.pack("<d", v))[0]
def pack_qwords(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
def pack_f(vals): return pack_qwords([bits(v) for v in vals])
SRC1F = [1.5, -2.0, 0.0, -0.0, 100.0, -100.0, math.inf, 3.25]
SRC2F = [2.5, -3.0, -0.0, 0.0, 99.0, -99.0, 1e308, 3.25]
SRC2BF = [-1.0, 7.5, 5.0, -5.0, -math.inf, 0.5, 42.0, -42.0]
OLDF = [10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 80.0]
def choose(a, b):
    return b if (math.isnan(a) or math.isnan(b) or a < b) else a
def model(src1f, src2f, oldf, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(bits(choose(src1f[lane], src2f[lane])))
        elif z: out.append(0)
        else: out.append(bits(oldf[lane]))
    return pack_qwords(out)
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,177,229,74,95,209], 2, ('x', 17), 50), ([98,177,229,202,95,209], 2, ('x', 17), 58), ([98,17,253,207,95,255], 15, ('x', 31), 15), ([98,177,133,73,95,192], 0, ('x', 16), 241), ([98,49,213,75,95,204], 9, ('x', 20), 83), ([98,17,141,205,95,197], 8, ('x', 29), 237), ([98,177,245,78,95,251], 7, ('x', 19), 22), ([98,177,173,76,95,221], 3, ('x', 21), 164), ([98,49,205,74,95,230], 12, ('x', 22), 98), ([98,177,237,73,95,201], 1, ('x', 17), 33), ([98,145,189,73,95,232], 5, ('x', 24), 129), ([98,49,197,79,95,208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vmaxpd", ("x", a), b, 8, cc, 6))
                base = [98,177,229,74,95,209]
                bad = []
                for idx, val in [(1,241),(1,161),(1,176),(1,178),(1,179),(2,101),(2,225),(2,228),(2,230),(2,231),(3,10),(3,42),(3,106),(3,90),(3,66),(3,72),(4,94),(4,96),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_f(OLDF), 3: pack_f(SRC1F), 17: pack_f(SRC2F)})
                    m.step(dec(mod, [98,177,229,74,95,209]))
                    self.assertEqual(m.zmm[2], model(SRC1F, SRC2F, OLDF, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1F, SRC2F, OLDF, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_f(OLDF), 3: pack_f(SRC1F), 17: pack_f(SRC2F)})
                    m.step(dec(mod, [98,177,229,202,95,209]))
                    self.assertEqual(m.zmm[2], model(SRC1F, SRC2F, OLDF, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack_f(OLDF), 0: pack_f(SRC1F), 31: pack_f(SRC2BF)})
                m.step(dec(mod, [98,17,253,207,95,255])); self.assertEqual(m.zmm[15], model(SRC1F, SRC2BF, OLDF, 0xFF, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack_f(OLDF), 15: pack_f(SRC1F), 16: pack_f(SRC2F)})
                m.step(dec(mod, [98,177,133,73,95,192])); self.assertEqual(m.zmm[0], model(SRC1F, SRC2F, OLDF, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack_f(OLDF), 5: pack_f(SRC1F), 20: pack_f(SRC2BF)})
                m.step(dec(mod, [98,49,213,75,95,204])); self.assertEqual(m.zmm[9], model(SRC1F, SRC2BF, OLDF, 0xAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={8: pack_f(OLDF), 14: pack_f(SRC1F), 29: pack_f(SRC2F)})
                m.step(dec(mod, [98,17,141,205,95,197])); self.assertEqual(m.zmm[8], model(SRC1F, SRC2F, OLDF, 0xFF, 1))
                # dest aliases first source (zmm3): read before write
                m = machine(mod, k={2: 0xFF}, zmm={3: pack_f(SRC1F), 17: pack_f(SRC2F)})
                m.step(dec(mod, [98,177,229,74,95,217])); self.assertEqual(m.zmm[3], model(SRC1F, SRC2F, SRC1F, 0xFF, 0))
                m = machine(mod, k={2: 0xAA}, zmm={3: pack_f(SRC1F), 17: pack_f(SRC2F)})
                m.step(dec(mod, [98,177,229,74,95,217])); self.assertEqual(m.zmm[3], model(SRC1F, SRC2F, SRC1F, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            # finite mix: src2 wins lanes 0,5; src1 wins 1,4,6; equal/signed-zero lanes 2,3,7 keep src1 bits
            m = machine(mod, k={2: 0xFF}, zmm={2: pack_f(OLDF), 3: pack_f(SRC1F), 17: pack_f(SRC2F)})
            m.step(dec(mod, [98,177,229,74,95,209]))
            lanes = [(m.zmm[2] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
            self.assertEqual(lanes, [bits(2.5), bits(-2.0), bits(0.0), bits(-0.0), bits(100.0), bits(-99.0), bits(math.inf), bits(3.25)])
            # mask 0 merging keeps old dest; zeroing clears
            m = machine(mod, k={2: 0}, zmm={2: pack_f(OLDF), 3: pack_f(SRC1F), 17: pack_f(SRC2F)})
            m.step(dec(mod, [98,177,229,74,95,209])); self.assertEqual(m.zmm[2], pack_f(OLDF))
            m = machine(mod, k={2: 0}, zmm={2: pack_f(OLDF), 3: pack_f(SRC1F), 17: pack_f(SRC2F)})
            m.step(dec(mod, [98,177,229,202,95,209])); self.assertEqual(m.zmm[2], 0)
            # NaN in either source returns second-source bits
            nan1 = 0x7FF8000000000001; nan2 = 0xFFF8000000000002; snan = 0x7FF0000000000001
            src1 = pack_qwords([nan1, bits(1.0), snan] + [bits(v) for v in SRC1F[3:]])
            src2 = pack_qwords([bits(1.0), nan2, bits(2.0)] + [bits(v) for v in SRC2F[3:]])
            m = machine(mod, k={2: 0xFF}, zmm={2: pack_f(OLDF), 3: src1, 17: src2})
            m.step(dec(mod, [98,177,229,74,95,209]))
            lanes = [(m.zmm[2] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
            self.assertEqual(lanes[:3], [bits(1.0), nan2, bits(2.0)])
            # top mask bit touches only lane 7
            m = machine(mod, k={2: 0x80}, zmm={2: pack_f(OLDF), 3: pack_f(SRC1F), 17: pack_f(SRC2BF)})
            m.step(dec(mod, [98,177,229,74,95,209]))
            self.assertEqual(m.zmm[2], model(SRC1F, SRC2BF, OLDF, 0x80, 0))
if __name__ == "__main__": unittest.main()
