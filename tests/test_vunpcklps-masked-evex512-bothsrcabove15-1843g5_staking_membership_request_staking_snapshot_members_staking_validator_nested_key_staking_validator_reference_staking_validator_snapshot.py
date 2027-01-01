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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
OLD = [2684354560, 2701197569, 2718040578, 2734883587, 2751726596, 2768569605, 2785412614, 2802255623, 2819098632, 2835941641, 2852784650, 2869627659, 2886470668, 2903313677, 2920156686, 2936999695]
SRC1 = [285212672, 571543825, 857874978, 1144206131, 1430537284, 1716868437, 2003199590, 2289530743, 2575861896, 2862193049, 3148524202, 3434855355, 3721186508, 4007517661, 4293848814, 4580179967]
SRC2 = [570425344, 823070479, 1075715614, 1328360749, 1581005884, 1833651019, 2086296154, 2338941289, 2591586424, 2844231559, 3096876694, 3349521829, 3602166964, 3854812099, 4107457234, 4360102369]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(16):
        chunk, sub = lane & 12, lane & 3
        if mask >> lane & 1:
            out.append((s1[chunk], s2[chunk], s1[chunk + 1], s2[chunk + 1])[sub])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 116, 66, 20, 210], 2, ('x', 18), 274, 6), ([98, 177, 116, 194, 20, 210], 2, ('x', 18), 282, 6), ([98, 17, 4, 199, 20, 254], 15, ('x', 30), 511, 6), ([98, 177, 124, 65, 20, 192], 0, ('x', 16), 257, 6), ([98, 49, 20, 67, 20, 204], 9, ('x', 20), 467, 6), ([98, 49, 60, 197, 20, 193], 8, ('x', 17), 397, 6), ([98, 177, 100, 70, 20, 255], 7, ('x', 23), 310, 6), ([98, 145, 84, 68, 20, 218], 3, ('x', 26), 340, 6), ([98, 17, 76, 66, 20, 227], 12, ('x', 27), 354, 6), ([98, 145, 116, 65, 20, 207], 1, ('x', 31), 273, 6), ([98, 177, 60, 65, 20, 232], 5, ('x', 16), 385, 6), ([98, 49, 4, 71, 20, 210], 10, ('x', 18), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vunpcklps", ("x", a), b, 16, cc, size))
                base = [98, 177, 116, 66, 20, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 244), (2, 112), (2, 117), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 21), (4, 0), (4, 54), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 39321, 13107, 1114111, 26214]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 116, 66, 20, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 116, 194, 20, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={15: pack(OLD), 31: pack(SRC1), 30: pack(SRC2)})
                m.step(dec(mod, [98, 17, 4, 199, 20, 254]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC2, OLD, 0xFFFF, 1))
                m = machine(mod, k={1: 0xC3C3}, zmm={0: pack(OLD), 16: pack(SRC1)})
                # src1==src2==zmm16 here: both sources are the same register
                m.step(dec(mod, [98, 177, 124, 65, 20, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, OLD, 0xC3C3, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 20, 67, 20, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 0xFFFF}, zmm={8: pack(OLD), 24: pack(SRC1), 17: pack(SRC2)})
                m.step(dec(mod, [98, 49, 60, 197, 20, 193]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 0xFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 66, 20, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, SRC1[0])
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, SRC2[0])
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFFFFFF, SRC1[1])
            self.assertEqual((m.zmm[2] >> 96) & 0xFFFFFFFF, SRC2[1])
            self.assertEqual((m.zmm[2] >> 128) & 0xFFFFFFFF, SRC1[4])
            self.assertEqual((m.zmm[2] >> 160) & 0xFFFFFFFF, SRC2[4])
            self.assertEqual((m.zmm[2] >> 384) & 0xFFFFFFFF, SRC1[12])
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, SRC2[13])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 66, 20, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 116, 194, 20, 210]))
            self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
