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
BITS = 32; LANES = 16; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [16909060, 303240213, 589571366, 875902519, 1162233672, 1448564825, 1734895978, 2021227131, 2307558284, 2593889437, 2880220590, 3166551743, 3452882896, 3739214049, 4025545202, 16909059]
S2 = [2684354560, 2701197569, 2718040578, 2734883587, 2751726596, 2768569605, 2785412614, 2802255623, 2819098632, 2835941641, 2852784650, 2869627659, 2886470668, 2903313677, 2920156686, 2936999695]
OLD = [1342177280, 1628508433, 1914839586, 2201170739, 2487501892, 2773833045, 3060164198, 3346495351, 3632826504, 3919157657, 4205488810, 196852667, 483183820, 769514973, 1055846126, 1342177279]
def model(s1, s2, old, mask, z):
    packed = [s2[i] for i in range(LANES) if mask >> i & 1]
    out = packed + [0 if z else old[i] for i in range(len(packed), LANES)]
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 178, 125, 74, 139, 225], 17, ('x', 4), 2, 6), ([98, 178, 125, 202, 139, 225], 17, ('x', 4), 10, 6), ([98, 130, 125, 207, 139, 231], 31, ('x', 20), 15, 6), ([98, 178, 125, 73, 139, 192], 16, ('x', 0), 1, 6), ([98, 34, 125, 74, 139, 249], 17, ('x', 31), 2, 6), ([98, 130, 125, 75, 139, 192], 24, ('x', 16), 3, 6), ([98, 18, 125, 205, 139, 201], 25, ('x', 9), 13, 6), ([98, 162, 125, 78, 139, 204], 20, ('x', 17), 6, 6), ([98, 162, 125, 74, 139, 201], 17, ('x', 17), 2, 6), ([98, 2, 125, 76, 139, 230], 30, ('x', 28), 4, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcompressd", ("x", a), b, 64, cc, size))
                base = [98, 178, 125, 74, 139, 225]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (2, 253), (2, 121), (2, 124), (2, 126), (2, 127), (2, 117), (2, 61), (2, 5), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 138), (4, 140), (4, 0), (4, 66), (5, 33), (5, 97), (5, 161)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 15420, 131071, 16777215]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 178, 125, 74, 139, 225]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 178, 125, 202, 139, 225]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 125, 74, 139, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0b0, 0))
                m = machine(mod, k={5: 0xc0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 18, 125, 205, 139, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0c0, 1))
                m = machine(mod, k={7: 0xf0f0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 130, 125, 207, 139, 231]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0f0, 1))
if __name__ == "__main__": unittest.main()
