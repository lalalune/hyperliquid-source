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
def fbits(v): return struct.unpack("<Q", struct.pack("<d", v))[0]
def pack_qwords(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
INF = float("inf")
SRC1 = [fbits(1.5), fbits(-2.0), fbits(0.0), fbits(-0.0), fbits(INF), fbits(-INF), 0x7FF8000000000001, fbits(4.0)]
SRC2 = [fbits(2.5), fbits(-3.0), fbits(-0.0), fbits(0.0), fbits(1e308), fbits(-1e308), fbits(-7.0), 0x7FF4000000001234]
SRC1B = [fbits(-5.0), fbits(9.75), 0x0000000000000001, fbits(-1e-300), 0xFFF80000000ABCDE, fbits(123456.789), fbits(-0.5), fbits(2.0)]
SRC2B = [fbits(-5.0), fbits(9.5), fbits(0.0), fbits(1e-300), fbits(0.25), 0x7FF0000000000001, fbits(-0.75), fbits(2.5)]
OLD = [0xDEAD000000000000 + i for i in range(8)]
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            a = struct.unpack("<d", struct.pack("<Q", src1[lane]))[0]
            b = struct.unpack("<d", struct.pack("<Q", src2[lane]))[0]
            out.append(src2[lane] if (a != a or b != b or a > b) else src1[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_qwords(out)
ALL = 0xFF
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 177, 229, 74, 93, 209], 2, ('x', 17), 50), ([98, 177, 229, 202, 93, 209], 2, ('x', 17), 58), ([98, 17, 253, 207, 93, 255], 15, ('x', 31), 15), ([98, 177, 133, 73, 93, 192], 0, ('x', 16), 241), ([98, 49, 213, 75, 93, 204], 9, ('x', 20), 83), ([98, 17, 141, 205, 93, 197], 8, ('x', 29), 237), ([98, 177, 245, 78, 93, 251], 7, ('x', 19), 22), ([98, 177, 173, 76, 93, 221], 3, ('x', 21), 164), ([98, 49, 205, 74, 93, 230], 12, ('x', 22), 98), ([98, 177, 237, 73, 93, 201], 1, ('x', 17), 33), ([98, 145, 189, 73, 93, 232], 5, ('x', 24), 129), ([98, 49, 197, 79, 93, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vminpd", ("x", a), b, 8, cc, 6))
                base = [98,177,229,74,93,209]
                bad = []
                for idx, val in [(1,241),(1,161),(1,178),(1,176),(1,179),(1,181),(1,185),(2,101),(2,225),(2,228),(2,230),(2,231),(3,10),(3,42),(3,106),(3,90),(3,66),(3,72),(4,92),(4,94),(4,102),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, (1 << 7) | 1, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_qwords(OLD), 3: pack_qwords(SRC1), 17: pack_qwords(SRC2)})
                    m.step(dec(mod, [98,177,229,74,93,209]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_qwords(OLD), 3: pack_qwords(SRC1), 17: pack_qwords(SRC2)})
                    m.step(dec(mod, [98,177,229,202,93,209]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_qwords(OLD), 3: pack_qwords(SRC1B), 17: pack_qwords(SRC2B)})
                    m.step(dec(mod, [98,177,229,74,93,209]))
                    self.assertEqual(m.zmm[2], model(SRC1B, SRC2B, OLD, mask, 0), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_qwords(OLD), 0: pack_qwords(SRC1B), 31: pack_qwords(SRC2B)})
                m.step(dec(mod, [98,17,253,207,93,255])); self.assertEqual(m.zmm[15], model(SRC1B, SRC2B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack_qwords(OLD), 15: pack_qwords(SRC1), 16: pack_qwords(SRC2)})
                m.step(dec(mod, [98,177,133,73,93,192])); self.assertEqual(m.zmm[0], model(SRC1, SRC2, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack_qwords(OLD), 5: pack_qwords(SRC1B), 20: pack_qwords(SRC2B)})
                m.step(dec(mod, [98,49,213,75,93,204])); self.assertEqual(m.zmm[9], model(SRC1B, SRC2B, OLD, 0xAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_qwords(OLD), 14: pack_qwords(SRC1), 29: pack_qwords(SRC2)})
                m.step(dec(mod, [98,17,141,205,93,197])); self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, ALL, 1))
                # dest aliases first source (zmm3): read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack_qwords(SRC1), 17: pack_qwords(SRC2)})
                m.step(dec(mod, [98,177,229,74,93,217])); self.assertEqual(m.zmm[3], model(SRC1, SRC2, SRC1, ALL, 0))
                m = machine(mod, k={2: 0xAA}, zmm={3: pack_qwords(SRC1), 17: pack_qwords(SRC2)})
                m.step(dec(mod, [98,177,229,74,93,217])); self.assertEqual(m.zmm[3], model(SRC1, SRC2, SRC1, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_qwords(OLD), 3: pack_qwords(SRC1), 17: pack_qwords(SRC2)})
            m.step(dec(mod, [98,177,229,74,93,209]))
            lanes = [(m.zmm[2] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
            # 1.5<2.5 src1; -2>-3 src2; +0/-0 src1 (+0); -0/+0 src1 (-0);
            # inf>1e308 src2; -inf<-1e308 src1; src1 NaN -> src2 -7;
            # src2 sNaN -> src2 bits unchanged
            self.assertEqual(lanes, [fbits(1.5), fbits(-3.0), fbits(0.0), fbits(-0.0), fbits(1e308), fbits(-INF), fbits(-7.0), 0x7FF4000000001234])
            m = machine(mod, k={2: 0}, zmm={2: pack_qwords(OLD), 3: pack_qwords(SRC1), 17: pack_qwords(SRC2)})
            m.step(dec(mod, [98,177,229,74,93,209])); self.assertEqual(m.zmm[2], pack_qwords(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_qwords(OLD), 3: pack_qwords(SRC1), 17: pack_qwords(SRC2)})
            m.step(dec(mod, [98,177,229,202,93,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 7}, zmm={2: pack_qwords(OLD), 3: pack_qwords(SRC1), 17: pack_qwords(SRC2)})
            m.step(dec(mod, [98,177,229,74,93,209]))
            self.assertEqual((m.zmm[2] >> 448) & 0xFFFFFFFFFFFFFFFF, 0x7FF4000000001234)
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack_qwords(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
