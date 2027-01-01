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
OLD = [1229764173248856064, 1229765277072294145, 1374444518925009410, 1374445622748447491]
S1 = [11601272640106397696, 11601555218906546433, 11745952985782551042, 11746235564582699779]
S2 = [12826251738751172608, 12898591911589249281, 12826816896351470082, 12899157069189546755]
def model(s1, s2, old, imm, mask, z):
    picks = [s1[imm & 1], s2[imm >> 1 & 1], s1[2 + (imm >> 2 & 1)], s2[2 + (imm >> 3 & 1)]]
    out = []
    for lane in range(4):
        if mask >> lane & 1: out.append(picks[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg256BothSrcAbove15Imm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 245, 34, 198, 210, 27], 2, ('x', 18), 14098, 7), ([98, 177, 245, 162, 198, 210, 27], 2, ('x', 18), 14106, 7), ([98, 17, 133, 167, 198, 255, 255], 15, ('x', 31), 131071, 7), ([98, 177, 253, 33, 198, 192, 0], 0, ('x', 16), 257, 7), ([98, 49, 149, 35, 198, 205, 39], 9, ('x', 21), 20435, 7), ([98, 17, 221, 165, 198, 198, 147], 8, ('x', 30), 75597, 7), ([98, 177, 229, 38, 198, 249, 228], 7, ('x', 17), 117046, 7), ([98, 177, 213, 36, 198, 222, 78], 3, ('x', 22), 40276, 7), ([98, 17, 205, 34, 198, 230, 57], 12, ('x', 30), 29538, 7), ([98, 145, 245, 33, 198, 201, 27], 1, ('x', 25), 14097, 7), ([98, 177, 189, 33, 198, 232, 198], 5, ('x', 16), 101761, 7), ([98, 49, 133, 39, 198, 210, 85], 10, ('x', 18), 44023, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vshufpd", ("x", a), b, 4, cc, size))
                base = [98, 177, 245, 34, 198, 210, 27]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 161), (1, 241), (1, 185), (1, 181), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 194), (4, 6), (4, 22), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 15, 10, 5, 9, 3, 527, 6]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 300), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, [98, 177, 245, 34, 198, 210, 27]))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, 0x1B, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(S1, S2, OLD, 0x1B, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 300), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, [98, 177, 245, 162, 198, 210, 27]))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, 0x1B, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xF}, zmm={15: pack(OLD), 31: pack(S1)})
                m.step(dec(mod, [98, 17, 133, 167, 198, 255, 255]))
                self.assertEqual(m.zmm[15], model(S1, S1, OLD, 0xFF, 0xF, 1))
                m = machine(mod, k={1: 0xA}, zmm={0: pack(OLD), 16: pack(S1)})
                m.step(dec(mod, [98, 177, 253, 33, 198, 192, 0]))
                self.assertEqual(m.zmm[0], model(S1, S1, OLD, 0x00, 0xA, 0))
                m = machine(mod, k={3: 0xA}, zmm={9: pack(OLD), 29: pack(S1), 21: pack(S2)})
                m.step(dec(mod, [98, 49, 149, 35, 198, 205, 39]))
                self.assertEqual(m.zmm[9], model(S1, S2, OLD, 0x27, 0xA, 0))
                m = machine(mod, k={5: 0xF}, zmm={8: pack(OLD), 20: pack(S1), 30: pack(S2)})
                m.step(dec(mod, [98, 17, 221, 165, 198, 198, 147]))
                self.assertEqual(m.zmm[8], model(S1, S2, OLD, 0x93, 0xF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xF}, zmm={2: pack(OLD) | (0xFF << 300), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 177, 245, 34, 198, 210, 27]))
            self.assertEqual(m.zmm[2], model(S1, S2, OLD, 0x1B, 0xF, 0))
            # imm 0x1B bits 1,1,0,1: S1[1], S2[1], S1[2], S2[3]
            self.assertEqual(m.zmm[2] & 0xFFFFFFFFFFFFFFFF, S1[1])
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFFFFFFFFFFFFFF, S2[1])
            self.assertEqual((m.zmm[2] >> 128) & 0xFFFFFFFFFFFFFFFF, S1[2])
            self.assertEqual((m.zmm[2] >> 192) & 0xFFFFFFFFFFFFFFFF, S2[3])
            self.assertEqual(m.zmm[2] >> 256, 0)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 177, 245, 34, 198, 210, 27]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 177, 245, 162, 198, 210, 27]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xA}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 177, 245, 162, 198, 210, 27]))
            self.assertEqual(m.zmm[2], model(S1, S2, OLD, 0x1B, 0xA, 1))
if __name__ == "__main__": unittest.main()
