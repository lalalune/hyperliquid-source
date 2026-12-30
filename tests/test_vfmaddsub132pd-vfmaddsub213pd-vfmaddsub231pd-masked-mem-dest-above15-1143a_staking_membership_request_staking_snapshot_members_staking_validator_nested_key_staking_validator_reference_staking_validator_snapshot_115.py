import struct, sys, unittest
from fractions import Fraction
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

def machine(mod, zmm=None, k=None, mem=None, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def f64bits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
D = [1.5 + 0.25 * i for i in range(8)]
S = [-2.0 + 0.5 * i for i in range(8)]
M = [0.125 * (i + 1) for i in range(8)]
D[0] = S[0] = 1.00000095367431640625; M[0] = -1.0
D[1] = 9007199254740992.0; S[1] = 1.5; M[1] = -13510798882111488.0
def pack(vals): return sum(f64bits(v) << (64 * i) for i, v in enumerate(vals))
def model(kind, mask, width, zero):
    out = 0
    for i in range(width // 8):
        if (mask >> i) & 1:
            d, s, m = Fraction(D[i]), Fraction(S[i]), Fraction(M[i])
            sign = 1 if i % 2 else -1
            exact = d * m + sign * s if kind == 0 else s * d + sign * m if kind == 1 else s * m + sign * d
            bits = struct.unpack("<Q", struct.pack("<d", float(exact)))[0]
        elif zero:
            bits = 0
        else:
            bits = f64bits(D[i])
        out |= bits << (64 * i)
    return out

class MaskedMemDestAbove15Vfmaddsub132pdVfmaddsub213pdVfmaddsub231pd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xD5, 0x0A, 0x96, 0x48, 0x02], "vfmaddsub132pd", 17, ("m", 0, None, 1, 32, False), 16, 2 | 5 << 8, 7),
                    ([0x62, 0x22, 0xAD, 0xA3, 0xA6, 0x4C, 0x81, 0x02], "vfmaddsub213pd", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 64 | 26 << 8, 8),
                    ([0x62, 0x62, 0x8D, 0xC7, 0xB6, 0x38], "vfmaddsub231pd", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 128 | 30 << 8, 6),
                    ([0x62, 0xE2, 0xD5, 0x4A, 0x96, 0x48, 0x01], "vfmaddsub132pd", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 5 << 8, 7),
                    ([0x62, 0x62, 0x8D, 0x07, 0xA6, 0x38], "vfmaddsub213pd", 31, ("m", 0, None, 1, 0, False), 16, 7 | 64 | 30 << 8, 6),
                    ([0x62, 0xE2, 0xD5, 0x2A, 0xB6, 0x48, 0x01], "vfmaddsub231pd", 17, ("m", 0, None, 1, 32, False), 32, 2 | 16 | 128 | 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0xD5, 0x2A, 0xB6, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE0), (1, 0xE1),
                                 (2, 0x55), (2, 0xD1), (2, 0xD4), (2, 0xD6),
                                 (3, 0x3A), (3, 0x28), (3, 0xEA),
                                 (4, 0x98), (4, 0xA8), (4, 0xB8), (4, 0x16),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for kind, opc in enumerate((0x96, 0xA6, 0xB6)):
                    m = machine(mod, zmm={31: pack(D), 30: pack(S)},
                                k={7: 0xA5}, mem={0: (64, pack(M))})
                    m.step(dec(mod, [0x62, 0x62, 0x8D, 0xC7, opc, 0x38]))
                    self.assertEqual(m.zmm[31], model(kind, 0xA5, 64, True))
                    m = machine(mod, zmm={25: pack(D[:4]) | (0xFF << 300), 26: pack(S[:4])},
                                k={3: 0xA}, regs={1: 0, 8: 0}, mem={64: (32, pack(M[:4]))})
                    m.step(dec(mod, [0x62, 0x22, 0xAD, 0x23, opc, 0x4C, 0x81, 0x02]))
                    self.assertEqual(m.zmm[25], model(kind, 0xA, 32, False))
                    m = machine(mod, zmm={17: pack(D[:2]) | (0xFF << 200), 5: pack(S[:2])},
                                k={2: 0x1}, mem={32: (16, pack(M[:2]))})
                    m.step(dec(mod, [0x62, 0xE2, 0xD5, 0x8A, opc, 0x48, 0x02]))
                    self.assertEqual(m.zmm[17], model(kind, 0x1, 16, True))
                    self.assertEqual(m.xmm[17], model(kind, 0x1, 16, True))
if __name__ == "__main__":
    unittest.main()
