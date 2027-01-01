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
S2 = [4096, 4369, 4642, 4915, 5188, 5461, 5734, 6007, 6280, 6553, 6826, 7099, 7372, 7645, 7918, 8191, 8464, 8737, 9010, 9283, 9556, 9829, 10102, 10375, 10648, 10921, 11194, 11467, 11740, 12013, 12286, 12559]
OLD = [32768, 33025, 33282, 33539, 33796, 34053, 34310, 34567, 34824, 35081, 35338, 35595, 35852, 36109, 36366, 36623, 36880, 37137, 37394, 37651, 37908, 38165, 38422, 38679, 38936, 39193, 39450, 39707, 39964, 40221, 40478, 40735]
def model(src, old, mask, z):
    out = []; idx = 0
    for lane in range(32):
        if mask >> lane & 1:
            out.append(src[idx]); idx += 1
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 253, 74, 98, 204], 17, ('x', 4), 2, 6), ([98, 226, 253, 202, 98, 204], 17, ('x', 4), 10, 6), ([98, 34, 253, 207, 98, 252], 31, ('x', 20), 15, 6), ([98, 226, 253, 73, 98, 192], 16, ('x', 0), 1, 6), ([98, 130, 253, 74, 98, 207], 17, ('x', 31), 2, 6), ([98, 34, 253, 75, 98, 192], 24, ('x', 16), 3, 6), ([98, 66, 253, 205, 98, 201], 25, ('x', 9), 13, 6), ([98, 162, 253, 78, 98, 225], 20, ('x', 17), 6, 6), ([98, 162, 253, 74, 98, 201], 17, ('x', 17), 2, 6), ([98, 2, 253, 76, 98, 244], 30, ('x', 28), 4, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpexpandw", ("x", a), b, 64, cc, size))
                base = [98, 226, 253, 74, 98, 204]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 242), (1, 230), (2, 125), (2, 249), (2, 245), (2, 252), (2, 254), (2, 255), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 97), (4, 99), (4, 0), (4, 255), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 1010580540, 8589934591, 1099511627775, 65535, 4294901760]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 253, 74, 98, 204]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 253, 202, 98, 204]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 1), hex(mask))
                # anchor: mask bits 0 and 2 set -> dest words 0,2 = src words 0,1
                m = machine(mod, k={2: 0b101}, zmm={17: pack(OLD), 4: pack(S2)})
                m.step(dec(mod, [98, 226, 253, 74, 98, 204]))
                self.assertEqual(m.zmm[17] & 0xFFFF, S2[0])
                self.assertEqual((m.zmm[17] >> 16) & 0xFFFF, OLD[1])
                self.assertEqual((m.zmm[17] >> 32) & 0xFFFF, S2[1])
                m = machine(mod, k={2: 0xb0b0b0b0}, zmm={17: pack(S2)})
                m.step(dec(mod, [98, 162, 253, 74, 98, 201]))
                self.assertEqual(m.zmm[17], model(S2, S2, 0xb0b0b0b0, 0))
                m = machine(mod, k={5: 0xc0c0c0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 66, 253, 205, 98, 201]))
                self.assertEqual(m.zmm[25], model(S2, OLD, 0xc0c0c0c0, 1))
                m = machine(mod, k={7: 0xf0f0f0f0}, zmm={31: pack(OLD), 20: pack(S2)})
                m.step(dec(mod, [98, 34, 253, 207, 98, 252]))
                self.assertEqual(m.zmm[31], model(S2, OLD, 0xf0f0f0f0, 1))
if __name__ == "__main__": unittest.main()
