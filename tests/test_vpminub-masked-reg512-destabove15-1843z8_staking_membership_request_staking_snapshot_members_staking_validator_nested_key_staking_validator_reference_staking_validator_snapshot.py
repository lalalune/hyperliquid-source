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
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
S1 = [0, 1, 255, 128, 127, 254, 0x80, 0x7F, 200, 100, 255, 0, 128, 127, 64, 192] + [(i * 37 + 11) & 0xFF for i in range(48)]
S2 = [0, 255, 1, 127, 128, 2, 0x7F, 0x80, 100, 200, 0, 255, 255, 128, 192, 64] + [(i * 91 + 7) & 0xFF for i in range(48)]
OLD = [(i * 53 + 9) & 0xFF for i in range(64)]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(64):
        if mask >> lane & 1: out.append(min(s1[lane], s2[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 225, 85, 74, 218, 204], 17, ('x', 4), 82, 6), ([98, 225, 85, 202, 218, 204], 17, ('x', 4), 90, 6), ([98, 33, 93, 199, 218, 252], 31, ('x', 20), 335, 6), ([98, 225, 125, 73, 218, 192], 16, ('x', 0), 1, 6), ([98, 129, 85, 74, 218, 207], 17, ('x', 31), 82, 6), ([98, 33, 125, 67, 218, 192], 24, ('x', 16), 259, 6), ([98, 65, 53, 205, 218, 201], 25, ('x', 9), 157, 6), ([98, 161, 117, 70, 218, 225], 20, ('x', 17), 278, 6), ([98, 161, 117, 66, 218, 201], 17, ('x', 17), 274, 6), ([98, 1, 101, 76, 218, 244], 30, ('x', 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpminub", ("x", a), b, 64, cc, size))
                base = [98, 225, 85, 74, 218, 204]
                bad = []
                for idx, val in [(1, 241), (1, 224), (1, 226), (1, 227), (1, 233), (1, 229), (2, 213), (2, 84), (2, 86), (2, 87), (2, 80), (3, 10), (3, 42), (3, 106), (3, 90), (3, 72), (4, 219), (4, 217), (4, 0), (4, 255), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, (1 << 64) - 1, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0x8000000000000001, 0x0FF00FF00FF00FF0, (1 << 65) - 1, 0xFFFFFFFFFFFFFFFF]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 85, 74, 218, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 85, 202, 218, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xB0B0B0B0B0B0B0B0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 161, 117, 66, 218, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xB0B0B0B0B0B0B0B0, 0))
                m = machine(mod, k={5: 0xC0C0C0C0C0C0C0C0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 65, 53, 205, 218, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xC0C0C0C0C0C0C0C0, 1))
                m = machine(mod, k={7: 0xF0F0F0F0F0F0F0F0}, zmm={31: pack(OLD), 20: pack(S1)})
                m.step(dec(mod, [98, 33, 93, 199, 218, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xF0F0F0F0F0F0F0F0, 1))
if __name__ == "__main__": unittest.main()
