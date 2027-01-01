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
BITS = 64; LANES = 8; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [11529215046068469760, 11529215046068469761, 11529215046068469762, 11529215046068469763, 11529215046068469764, 11529215046068469765, 11529215046068469766, 11529215046068469767]
S2 = [12682136550675316736, 12682136550675316737, 12682136550675316738, 12682136550675316739, 12682136550675316740, 12682136550675316741, 12682136550675316742, 12682136550675316743]
OLD = [13835058055282163712, 13835058055282163713, 13835058055282163714, 13835058055282163715, 13835058055282163716, 13835058055282163717, 13835058055282163718, 13835058055282163719]
def model(s1, s2, old, mask, z, imm):
    concat = pack(s1) << 512 | pack(s2)
    shifted = concat >> ((imm & 7) * 64)
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append((shifted >> (64 * lane)) & LMASK)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 179, 245, 66, 3, 210, 150], 2, ('x', 18), 72034, 7), ([98, 179, 245, 194, 3, 210, 228], 2, ('x', 18), 73290, 7), ([98, 51, 133, 199, 3, 248, 0], 15, ('x', 16), 126991, 7), ([98, 147, 253, 65, 3, 199, 255], 0, ('x', 31), 69617, 7), ([98, 51, 181, 67, 3, 204, 78], 9, ('x', 20), 103651, 7), ([98, 19, 221, 197, 3, 197, 147], 8, ('x', 29), 84285, 7), ([98, 179, 157, 70, 3, 251, 39], 7, ('x', 19), 115318, 7), ([98, 179, 141, 68, 3, 221, 108], 3, ('x', 21), 124612, 7), ([98, 51, 229, 66, 3, 230, 177], 12, ('x', 22), 80658, 7), ([98, 179, 245, 65, 3, 201, 128], 1, ('x', 17), 71681, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("valignq", ("x", a), b, 64, cc, size))
                base = [98, 179, 245, 66, 3, 210, 150]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 178), (1, 163), (1, 243), (1, 187), (1, 183), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 2), (4, 4), (4, 252), (4, 0), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 511]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, [98, 179, 245, 66, 3, 210, 150]))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, mask, 0, 0x96), hex(mask))
                    self.assertEqual(m.xmm[2], model(S1, S2, OLD, mask, 0, 0x96) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, [98, 179, 245, 194, 3, 210, 228]))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, mask, 1, 0xE4), hex(mask))
                for imm in range(256):
                    raw = list([98, 179, 245, 66, 3, 210, 150]); raw[6] = imm
                    m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, 0xFF, 0, imm), hex(imm))
                m = machine(mod, k={7: 0xF0}, zmm={15: pack(OLD), 31: pack(S1), 16: pack(S2)})
                m.step(dec(mod, [98, 51, 133, 199, 3, 248, 0]))
                self.assertEqual(m.zmm[15], model(S1, S2, OLD, 0xF0, 1, 0x00))
                m = machine(mod, k={1: 0x0F}, zmm={0: pack(OLD), 16: pack(S1), 31: pack(S2)})
                m.step(dec(mod, [98, 147, 253, 65, 3, 199, 255]))
                self.assertEqual(m.zmm[0], model(S1, S2, OLD, 0x0F, 0, 0xFF))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 25: pack(S1), 20: pack(S2)})
                m.step(dec(mod, [98, 51, 181, 67, 3, 204, 78]))
                self.assertEqual(m.zmm[9], model(S1, S2, OLD, 0xAA, 0, 0x4E))
                m = machine(mod, k={1: 0xB0}, zmm={1: pack(OLD), 17: pack(S1)})
                m.step(dec(mod, [98, 179, 245, 65, 3, 201, 128]))
                self.assertEqual(m.zmm[1], model(S1, S1, OLD, 0xB0, 0, 0x80))
    def test_anchors(self):
        for mod in MODULES:
            # imm & 7 == 0 takes the second source whole
            for imm in (0x00, 0x08, 0x80):
                raw = list([98, 179, 245, 66, 3, 210, 150]); raw[6] = imm
                m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
                m.step(dec(mod, raw))
                self.assertEqual(m.zmm[2], pack(S2), hex(imm))
            # imm & 7 == 7: lane0 is second-source lane7, lanes1-7 first-source lanes0-6
            raw = list([98, 179, 245, 66, 3, 210, 150]); raw[6] = 0xFF
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, raw))
            self.assertEqual(m.zmm[2], pack([S2[7]] + S1[:7]))
            # imm & 7 == 1
            raw = list([98, 179, 245, 66, 3, 210, 150]); raw[6] = 0x01
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, raw))
            self.assertEqual(m.zmm[2], pack(S2[1:] + [S1[0]]))
if __name__ == "__main__": unittest.main()
