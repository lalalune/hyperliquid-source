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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
OLD = [1229764173248856064, 1229765277072294145, 1374444518925009410, 1374445622748447491, 1519124864601162756, 1519125968424600837, 1663805210277316102, 1663806314100754183]
SRC1 = [6510516211317473280, 6582856384155549953, 6510518418964349442, 6582858591802426115, 6799876902669779972, 6872217075507856645, 6799879110316656134, 6872219283154732807]
SRC2 = [11935946387415367680, 11935947491238805761, 12080626733091521026, 12080627836914959107, 11935950802709120004, 11935951906532558085, 12080631148385273350, 12080632252208711431]
def model(src1, src2, old, imm, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            sel = (lane & 6) | ((imm >> lane) & 1)
            out.append((src1 if lane % 2 == 0 else src2)[sel])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15Imm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 245, 66, 198, 210, 27], 2, ('x', 18), 13905, 7), ([98, 177, 245, 194, 198, 210, 27], 2, ('x', 18), 14161, 7), ([98, 17, 133, 199, 198, 254, 255], 15, ('x', 30), 131071, 7), ([98, 177, 253, 65, 198, 193, 0], 0, ('x', 17), 48, 7), ([98, 17, 149, 67, 198, 204, 39], 9, ('x', 28), 20093, 7), ([98, 49, 149, 197, 198, 196, 147], 8, ('x', 20), 75709, 7), ([98, 177, 229, 70, 198, 253, 228], 7, ('x', 21), 116947, 7), ([98, 177, 213, 68, 198, 222, 78], 3, ('x', 22), 40085, 7), ([98, 49, 205, 66, 198, 231, 57], 12, ('x', 23), 29270, 7), ([98, 177, 245, 65, 198, 200, 27], 1, ('x', 16), 13873, 7), ([98, 145, 189, 65, 198, 233, 198], 5, ('x', 25), 101432, 7), ([98, 17, 133, 71, 198, 215, 85], 10, ('x', 31), 43775, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vshufpd", ("x", a), b, 8, cc, size))
                base = [98, 177, 245, 66, 198, 210, 27]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 194), (4, 0), (4, 54), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 153, 51, 1279, 102]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 245, 66, 198, 210, 27]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0x1B, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, 0x1B, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 245, 194, 198, 210, 27]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0x1B, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(OLD), 31: pack(SRC1), 30: pack(SRC2)})
                m.step(dec(mod, [98, 17, 133, 199, 198, 254, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC2, OLD, 0xFF, 0xFF, 1))
                m = machine(mod, k={1: 0xC3}, zmm={0: pack(OLD), 16: pack(SRC1), 17: pack(SRC2)})
                m.step(dec(mod, [98, 177, 253, 65, 198, 193, 0]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC2, OLD, 0x00, 0xC3, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 29: pack(SRC1), 28: pack(SRC2)})
                m.step(dec(mod, [98, 17, 149, 67, 198, 204, 39]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0x27, 0xAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={8: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 149, 197, 198, 196, 147]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 0x93, 0xFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 66, 198, 210, 27]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0x1B, 0xFF, 0))
            # imm 0x1B: lane0 src1[1], lane1 src2[1], lane2 src1[2],
            # lane3 src2[3], lane4 src1[5], lane5 src2[4],
            # lane6 src1[6], lane7 src2[6]
            self.assertEqual(m.zmm[2] & 0xFFFFFFFFFFFFFFFF, SRC1[1])
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFFFFFFFFFFFFFF, SRC2[1])
            self.assertEqual((m.zmm[2] >> 128) & 0xFFFFFFFFFFFFFFFF, SRC1[2])
            self.assertEqual((m.zmm[2] >> 192) & 0xFFFFFFFFFFFFFFFF, SRC2[3])
            self.assertEqual((m.zmm[2] >> 256) & 0xFFFFFFFFFFFFFFFF, SRC1[5])
            self.assertEqual((m.zmm[2] >> 320) & 0xFFFFFFFFFFFFFFFF, SRC2[4])
            self.assertEqual((m.zmm[2] >> 448) & 0xFFFFFFFFFFFFFFFF, SRC2[6])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 66, 198, 210, 27]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 194, 198, 210, 27]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAA}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 194, 198, 210, 27]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0x1B, 0xAA, 1))
if __name__ == "__main__": unittest.main()
