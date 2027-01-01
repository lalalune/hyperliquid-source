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
def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1<<64)-1)) << (64 * i)
    return out
S1 = [9223372036854775809, 0, 18446744073709551615, 9223372036854775807, 4611686018427387904, 13835058055282163712, 12345, 9223372036854776807]
S2 = [0, 9223372036854775808, 1, 9223372036854775813, 18446744073709551615, 0, 9223372036854775808, 7]
def model(src):
    return sum(((v >> 63) & 1) << i for i, v in enumerate(src))
class Unmasked512SourceAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 254, 72, 57, 209], 2, ('x', 17), 0, 6), ([98, 178, 254, 72, 57, 192], 0, ('x', 16), 0, 6), ([98, 146, 254, 72, 57, 255], 7, ('x', 31), 0, 6), ([98, 146, 254, 72, 57, 216], 3, ('x', 24), 0, 6), ([98, 146, 254, 72, 57, 233], 5, ('x', 25), 0, 6), ([98, 178, 254, 72, 57, 207], 1, ('x', 23), 0, 6), ([98, 146, 254, 72, 57, 240], 6, ('x', 24), 0, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovq2m", ("k", a), b, 64, cc, size))
                base = [98, 178, 254, 72, 57, 209]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 50), (1, 162), (1, 186), (1, 182), (2, 126), (2, 250), (2, 252), (2, 253), (2, 255), (2, 246), (3, 8), (3, 40), (3, 104), (3, 200), (3, 88), (3, 64), (3, 73), (3, 79), (4, 56), (4, 58), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # base k2,zmm17 ; old k2 all ones must be overwritten, rest zero
                m = machine(mod, k={2: 0xFF}, zmm={17: packq(S1)})
                m.step(dec(mod, [98, 178, 254, 72, 57, 209]))
                self.assertEqual(m.k[2], model(S1))
                self.assertEqual(m.k[2] >> 8, 0)
                # k0,zmm16
                m = machine(mod, k={0: 0xFF}, zmm={16: packq(S2)})
                m.step(dec(mod, [98, 178, 254, 72, 57, 192]))
                self.assertEqual(m.k[0], model(S2))
                # k7,zmm31
                m = machine(mod, k={7: 0xFF}, zmm={31: packq(S2)})
                m.step(dec(mod, [98, 146, 254, 72, 57, 255]))
                self.assertEqual(m.k[7], model(S2))
                # k5,zmm25
                m = machine(mod, k={5: 0xFF}, zmm={25: packq(S1)})
                m.step(dec(mod, [98, 146, 254, 72, 57, 233]))
                self.assertEqual(m.k[5], model(S1))
    def test_anchors(self):
        for mod in MODULES:
            # all sign bits set / clear, low bits ignored
            m = machine(mod, zmm={17: packq([(1<<63)|0x1234]*8)})
            m.step(dec(mod, [98, 178, 254, 72, 57, 209])); self.assertEqual(m.k[2], 0xFF)
            m = machine(mod, k={2:0xFF}, zmm={17: packq([((1<<63)-1)]*8)})
            m.step(dec(mod, [98, 178, 254, 72, 57, 209])); self.assertEqual(m.k[2], 0)
            # lone qword7 sign -> bit7 only; lone qword0 -> bit0
            vals=[0]*8; vals[7]=1<<63
            m = machine(mod, zmm={17: packq(vals)})
            m.step(dec(mod, [98, 178, 254, 72, 57, 209])); self.assertEqual(m.k[2], 0x80)
            vals=[1<<63]+[0]*7
            m = machine(mod, zmm={17: packq(vals)})
            m.step(dec(mod, [98, 178, 254, 72, 57, 209])); self.assertEqual(m.k[2], 0x01)
if __name__ == "__main__": unittest.main()
