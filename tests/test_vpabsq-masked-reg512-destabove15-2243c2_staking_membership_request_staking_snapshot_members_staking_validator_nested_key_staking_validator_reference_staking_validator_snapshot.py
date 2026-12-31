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
S = [0, 1, 18446744073709551615, 9223372036854775808, 9223372036854775807, 9223372036854775809, 18446744073709551614, 42]
OLD = [11889503016258109440, 11961843189096186113, 12034183361934262786, 12106523534772339459, 12178863707610416132, 12251203880448492805, 12323544053286569478, 12395884226124646151]
def model(src, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            v = src[lane] & LMASK
            out.append((-v) & LMASK if v & (1 << (BITS - 1)) else v)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 226, 253, 74, 31, 204], 17, ('x', 4), 2, 6), ([98, 226, 253, 202, 31, 204], 17, ('x', 4), 10, 6), ([98, 34, 253, 207, 31, 252], 31, ('x', 20), 15, 6), ([98, 226, 253, 73, 31, 192], 16, ('x', 0), 1, 6), ([98, 130, 253, 74, 31, 207], 17, ('x', 31), 2, 6), ([98, 34, 253, 75, 31, 192], 24, ('x', 16), 3, 6), ([98, 66, 253, 205, 31, 201], 25, ('x', 9), 13, 6), ([98, 162, 253, 78, 31, 225], 20, ('x', 17), 6, 6), ([98, 162, 253, 74, 31, 201], 17, ('x', 17), 2, 6), ([98, 2, 253, 76, 31, 244], 30, ('x', 28), 4, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpabsq", ("x", a), b, 64, cc, size))
                base = [98, 226, 253, 74, 31, 204]
                bad = []
                for idx, val in [(1, 242), (1, 225), (1, 227), (1, 224), (1, 234), (1, 230), (2, 245), (2, 133), (2, 125), (2, 252), (2, 254), (2, 255), (2, 249), (3, 72), (3, 66), (3, 90), (3, 10), (3, 42), (3, 106), (4, 30), (4, 28), (4, 220), (4, 254), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 65535]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(S)})
                    m.step(dec(mod, [98, 226, 253, 74, 31, 204]))
                    self.assertEqual(m.zmm[17], model(S, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(S)})
                    m.step(dec(mod, [98, 226, 253, 202, 31, 204]))
                    self.assertEqual(m.zmm[17], model(S, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xB0}, zmm={17: pack(S)})
                m.step(dec(mod, [98, 162, 253, 74, 31, 201]))
                self.assertEqual(m.zmm[17], model(S, S, 0xB0, 0))
                m = machine(mod, k={5: 0xC3}, zmm={25: pack(OLD), 9: pack(S)})
                m.step(dec(mod, [98, 66, 253, 205, 31, 201]))
                self.assertEqual(m.zmm[25], model(S, OLD, 0xC3, 1))
                m = machine(mod, k={7: 0xF0}, zmm={31: pack(OLD), 20: pack(S)})
                m.step(dec(mod, [98, 34, 253, 207, 31, 252]))
                self.assertEqual(m.zmm[31], model(S, OLD, 0xF0, 1))
if __name__ == "__main__": unittest.main()
