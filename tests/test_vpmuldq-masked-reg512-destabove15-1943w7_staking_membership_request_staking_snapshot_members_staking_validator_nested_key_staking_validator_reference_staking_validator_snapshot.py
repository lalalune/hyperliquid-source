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
S1 = [0, 1, 4294967295, 2147483648, 2147483647, 16045690981097406466, 1311768469162688510, 4294967299]
S2 = [0, 4294967295, 1, 2147483648, 2, 18446744069414584323, 12379813740432850943, 4294967294]
OLD = [9, 8, 7, 6, 1234605616436508552, 4, 3, 2]
def _s32(v):
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v >> 31 else v
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append((_s32(s1[lane]) * _s32(s2[lane])) & LMASK)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 226, 213, 74, 40, 204], 17, ('x', 4), 82, 6), ([98, 226, 213, 202, 40, 204], 17, ('x', 4), 90, 6), ([98, 34, 221, 199, 40, 252], 31, ('x', 20), 335, 6), ([98, 162, 253, 65, 40, 192], 16, ('x', 16), 257, 6), ([98, 130, 213, 74, 40, 207], 17, ('x', 31), 82, 6), ([98, 34, 253, 67, 40, 192], 24, ('x', 16), 259, 6), ([98, 66, 181, 205, 40, 201], 25, ('x', 9), 157, 6), ([98, 162, 245, 70, 40, 225], 20, ('x', 17), 278, 6), ([98, 162, 245, 66, 40, 201], 17, ('x', 17), 274, 6), ([98, 2, 229, 76, 40, 244], 30, ('x', 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmuldq", ("x", a), b, 64, cc, size))
                base = [98, 226, 213, 74, 40, 204]
                bad = []
                for idx, val in [(1, 242), (1, 224), (1, 225), (1, 227), (1, 234), (1, 230), (2, 85), (2, 212), (2, 214), (2, 215), (2, 209), (3, 10), (3, 42), (3, 106), (3, 90), (3, 72), (4, 71), (4, 254), (4, 0), (4, 255), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 63, 511, 65535]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 213, 74, 40, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 213, 202, 40, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xaa}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 245, 66, 40, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xaa, 0))
                m = machine(mod, k={5: 0xcc}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 66, 181, 205, 40, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xcc, 1))
                m = machine(mod, k={7: 0x55}, zmm={31: pack(OLD), 20: pack(S1)})
                m.step(dec(mod, [98, 34, 221, 199, 40, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0x55, 1))
if __name__ == "__main__": unittest.main()
