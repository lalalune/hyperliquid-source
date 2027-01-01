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
S1 = [-32768, 32767, -1, 0, 1, -2, 2, 100, -100, 12345, -12345, 30000, -30000, 7, -7, 0, 5, 5, -5, -5, 32767, -32768, 1, -1, 0, 999, -999, 42, -42, 16384, -16384, 3]
S2 = [32767, -32768, 0, 0, 0, -1, 1, 100, -101, 12344, -12346, 30001, -30001, 7, -8, 1, 5, 6, -5, -6, -32768, 32767, -1, 1, 0, 998, -1000, 42, -43, 16383, -16385, 3]
def model(s1, s2, mask, old, imm):
    pred = imm & 7
    out = 0
    for lane in range(32):
        if mask >> lane & 1:
            x, y = s1[lane] & 0xFFFF, s2[lane] & 0xFFFF
            hit = (x == y, x < y, x <= y, False, x != y, x >= y, x > y, True)[pred]
            bit = int(hit)
        else:
            bit = old >> lane & 1
        out |= bit << lane
    return out
class Masked512BothSrcAbove15Kdest(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 179, 245, 65, 62, 210, 1], 2, ('x', 18), 393, 7), ([98, 179, 133, 70, 62, 248, 7], 7, ('x', 16), 2046, 7), ([98, 147, 253, 65, 62, 199, 255], 0, ('x', 31), 65409, 7), ([98, 179, 245, 66, 62, 210, 0], 2, ('x', 18), 138, 7), ([98, 179, 181, 67, 62, 236, 2], 5, ('x', 20), 715, 7), ([98, 147, 221, 71, 62, 221, 5], 3, ('x', 29), 1447, 7), ([98, 179, 245, 65, 62, 201, 4], 1, ('x', 17), 1161, 7), ([98, 179, 141, 69, 62, 229, 6], 4, ('x', 21), 1781, 7), ([98, 179, 229, 68, 62, 246, 3], 6, ('x', 22), 924, 7), ([98, 179, 253, 65, 62, 208, 248], 2, ('x', 16), 63617, 7), ([98, 147, 133, 71, 62, 255, 2], 7, ('x', 31), 767, 7), ([98, 179, 157, 67, 62, 195, 1], 0, ('x', 19), 483, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcmpuw", ("k", a), b, 2, cc, size))
                base = [98, 179, 245, 65, 62, 210, 1]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 178), (1, 51), (1, 243), (1, 163), (1, 191), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 193), (3, 81), (3, 73), (3, 64), (3, 1), (3, 33), (3, 97), (4, 63), (4, 61), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in list(range(8)) + [255, 0xF8]:
                    raw = list([98, 179, 245, 65, 62, 210, 1]); raw[6] = imm
                    for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 65535, 4294901760, 19088743, 1103806595071]:
                        for old in [0, 4294967295, 2863311530, 1431655765, 305419896, 2147483649]:
                            m = machine(mod, k={1: mask, 2: old | (0xFF << 32)}, zmm={17: pack(S1), 18: pack(S2)})
                            m.step(dec(mod, raw))
                            self.assertEqual(m.k[2], model(S1, S2, mask, old, imm), (imm, hex(mask), hex(old)))
                m = machine(mod, k={6: 0xAAAAAAAA, 7: 0x55555555 | (1 << 40)}, zmm={31: pack(S1), 16: pack(S2)})
                m.step(dec(mod, [98, 179, 133, 70, 62, 248, 7]))
                self.assertEqual(m.k[7], model(S1, S2, 0xAAAAAAAA, 0x55555555, 7))
                m = machine(mod, k={1: (1 << 32) - 1, 0: 0xFF << 32}, zmm={16: pack(S1), 31: pack(S2)})
                m.step(dec(mod, [98, 147, 253, 65, 62, 199, 255]))
                self.assertEqual(m.k[0], model(S1, S2, (1 << 32) - 1, 0, 255))
                m = machine(mod, k={3: 0x0F0F0F0F, 5: 0xF0F0F0F0}, zmm={25: pack(S1), 20: pack(S2)})
                m.step(dec(mod, [98, 179, 181, 67, 62, 236, 2]))
                self.assertEqual(m.k[5], model(S1, S2, 0x0F0F0F0F, 0xF0F0F0F0, 2))
                # writemask aliasing k destination: k2{k2}, mask read before write
                m = machine(mod, k={2: 0xAAAAAAAA}, zmm={17: pack(S1), 18: pack(S2)})
                m.step(dec(mod, [98, 179, 245, 66, 62, 210, 0]))
                self.assertEqual(m.k[2], model(S1, S2, 0xAAAAAAAA, 0xAAAAAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            s1 = [-1, 0, 1, -32768, 32767] + [0] * 27
            s2 = [0, 0, 0, 32767, -32768] + [0] * 27
            # lt unsigned: lane 4 only (65535<0, 32768<32767 false; signed would differ)
            m = machine(mod, k={1: (1 << 32) - 1, 2: 0}, zmm={17: pack(s1), 18: pack(s2)})
            m.step(dec(mod, [98, 179, 245, 65, 62, 210, 1]))
            self.assertEqual(m.k[2] & 31, 0b10000)
            # mask 0 merging keeps old destination low 32, upper zeroed
            m = machine(mod, k={1: 0, 2: 0xDEADBEEF | (0xFF << 32)}, zmm={17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 179, 245, 65, 62, 210, 1]))
            self.assertEqual(m.k[2], 0xDEADBEEF)
            # predicate 3 false / 7 true under full mask
            for imm, want in [(3, 0), (7, (1 << 32) - 1)]:
                raw = list([98, 179, 245, 65, 62, 210, 1]); raw[6] = imm
                m = machine(mod, k={1: (1 << 32) - 1, 2: 0xAAAAAAAA}, zmm={17: pack(S1), 18: pack(S2)})
                m.step(dec(mod, raw))
                self.assertEqual(m.k[2], want)
if __name__ == "__main__": unittest.main()
