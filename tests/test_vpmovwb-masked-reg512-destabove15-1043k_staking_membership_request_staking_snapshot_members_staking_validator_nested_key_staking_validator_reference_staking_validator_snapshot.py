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
def packb(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
S1 = [48640, 48641, 48642, 48643, 48644, 48645, 48646, 48647, 48648, 48649, 48650, 48651, 48652, 48653, 48654, 48655, 48656, 48657, 48658, 48659, 48660, 48661, 48662, 48663, 48664, 48665, 48666, 48667, 48668, 48669, 48670, 48671]
S2 = [22144, 22145, 22146, 22147, 22148, 22149, 22150, 22151, 22152, 22153, 22154, 22155, 22156, 22157, 22158, 22159, 22160, 22161, 22162, 22163, 22164, 22165, 22166, 22167, 22168, 22169, 22170, 22171, 22172, 22173, 22174, 22175]
OLD = [160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191]
def model(src, old, mask, z):
    out = []
    for i in range(32):
        if mask >> i & 1: out.append(src[i] & 0xFF)
        elif z: out.append(0)
        else: out.append(old[i])
    return packb(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 126, 74, 48, 225], 17, ('x', 4), 2, 6), ([98, 178, 126, 202, 48, 225], 17, ('x', 4), 10, 6), ([98, 130, 126, 207, 48, 231], 31, ('x', 20), 15, 6), ([98, 178, 126, 73, 48, 192], 16, ('x', 0), 1, 6), ([98, 34, 126, 74, 48, 249], 17, ('x', 31), 2, 6), ([98, 130, 126, 75, 48, 192], 24, ('x', 16), 3, 6), ([98, 18, 126, 205, 48, 201], 25, ('x', 9), 13, 6), ([98, 162, 126, 78, 48, 204], 20, ('x', 17), 6, 6), ([98, 162, 126, 74, 48, 201], 17, ('x', 17), 2, 6), ([98, 2, 126, 76, 48, 230], 30, ('x', 28), 4, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovwb", ("x", a), b, 32, cc, size))
                base = [98, 178, 126, 74, 48, 225]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 186), (1, 182), (2, 254), (2, 122), (2, 124), (2, 125), (2, 127), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 49), (4, 50), (4, 0), (4, 255), (5, 33), (5, 97), (5, 161)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 1010580540, 8589934591, 1048575, 5, 4278255360, 18446744069414584320]:
                    m = machine(mod, k={2: mask}, zmm={17: packb(OLD) | (0xFF << 256), 4: packd(S2)})
                    m.step(dec(mod, [98, 178, 126, 74, 48, 225]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: packb(OLD) | (0xFF << 256), 4: packd(S2)})
                    m.step(dec(mod, [98, 178, 126, 202, 48, 225]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 1), hex(mask))
                alias_old = [(packd(S1) >> (8 * i)) & 0xFF for i in range(32)]
                m = machine(mod, k={2: 0xb0b0b0b0}, zmm={17: packd(S1)})
                m.step(dec(mod, [98, 162, 126, 74, 48, 201]))
                self.assertEqual(m.zmm[17], model(S1, alias_old, 0xb0b0b0b0, 0))
                m = machine(mod, k={5: 0xc0c0c0c0}, zmm={25: packb(OLD), 9: packd(S2)})
                m.step(dec(mod, [98, 18, 126, 205, 48, 201]))
                self.assertEqual(m.zmm[25], model(S2, OLD, 0xc0c0c0c0, 1))
                m = machine(mod, k={7: 0xf0f0f0f0}, zmm={31: packb(OLD), 20: packd(S1)})
                m.step(dec(mod, [98, 130, 126, 207, 48, 231]))
                self.assertEqual(m.zmm[31], model(S1, OLD, 0xf0f0f0f0, 1))
    def test_anchors(self):
        for mod in MODULES:
            # truncation: only low byte of each word survives
            m = machine(mod, k={2: 0xFFFFFFFF}, zmm={17: packb(OLD), 4: packd(S2)})
            m.step(dec(mod, [98, 178, 126, 74, 48, 225]))
            self.assertEqual([m.zmm[17] >> (8*i) & 0xFF for i in range(32)], [v & 0xFF for v in S2])
            # lone mask bit 31 takes word 31 low byte, rest zeroed with {z}
            m = machine(mod, k={2: 1 << 31}, zmm={17: packb(OLD), 4: packd(S2)})
            m.step(dec(mod, [98, 178, 126, 202, 48, 225]))
            self.assertEqual(m.zmm[17], (S2[31] & 0xFF) << (8*31))
            # mask bits above 31 ignored
            m = machine(mod, k={2: 0xFFFFFFFF00000000}, zmm={17: packb(OLD), 4: packd(S2)})
            m.step(dec(mod, [98, 178, 126, 74, 48, 225]))
            self.assertEqual(m.zmm[17], packb(OLD))
if __name__ == "__main__": unittest.main()
