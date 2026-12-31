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
SRC = [0, 1, 2, 3, 2147483648, 4294967295, 2147483647, 65536, 4294901760, 16711935, 1073741824, 255, 305419896, 2147483649, 32768, 1431655765]
OLD = [2684354560, 2970685713, 3257016866, 3543348019, 3829679172, 4116010325, 107374182, 393705335, 680036488, 966367641, 1252698794, 1539029947, 1825361100, 2111692253, 2398023406, 2684354559]
def model(src, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            out.append(32 - src[lane].bit_length() if src[lane] else 32)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 226, 125, 74, 68, 204], 17, ('x', 4), 2, 6), ([98, 226, 125, 202, 68, 204], 17, ('x', 4), 10, 6), ([98, 34, 125, 207, 68, 252], 31, ('x', 20), 15, 6), ([98, 226, 125, 73, 68, 192], 16, ('x', 0), 1, 6), ([98, 130, 125, 74, 68, 207], 17, ('x', 31), 2, 6), ([98, 34, 125, 75, 68, 192], 24, ('x', 16), 3, 6), ([98, 66, 125, 205, 68, 201], 25, ('x', 9), 13, 6), ([98, 162, 125, 78, 68, 225], 20, ('x', 17), 6, 6), ([98, 162, 125, 74, 68, 201], 17, ('x', 17), 2, 6), ([98, 2, 125, 76, 68, 244], 30, ('x', 28), 4, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vplzcntd", ("x", a), b, 64, cc, size))
                base = [98, 226, 125, 74, 68, 204]
                bad = []
                for idx, val in [(1, 242), (1, 225), (1, 227), (1, 224), (1, 234), (1, 230), (2, 253), (2, 124), (2, 126), (2, 127), (2, 121), (2, 117), (2, 61), (2, 93), (3, 10), (3, 42), (3, 106), (3, 90), (3, 66), (3, 72), (4, 69), (4, 67), (4, 244), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 4080, 131071, 16777215]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(SRC)})
                    m.step(dec(mod, [98, 226, 125, 74, 68, 204]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(SRC)})
                    m.step(dec(mod, [98, 226, 125, 202, 68, 204]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xB0B0}, zmm={17: pack(SRC)})
                m.step(dec(mod, [98, 162, 125, 74, 68, 201]))
                self.assertEqual(m.zmm[17], model(SRC, SRC, 0xB0B0, 0))
                m = machine(mod, k={5: 0xC0C0}, zmm={25: pack(OLD), 9: pack(SRC)})
                m.step(dec(mod, [98, 66, 125, 205, 68, 201]))
                self.assertEqual(m.zmm[25], model(SRC, OLD, 0xC0C0, 1))
                m = machine(mod, k={7: 0xF0F0}, zmm={31: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 34, 125, 207, 68, 252]))
                self.assertEqual(m.zmm[31], model(SRC, OLD, 0xF0F0, 1))
if __name__ == "__main__": unittest.main()
