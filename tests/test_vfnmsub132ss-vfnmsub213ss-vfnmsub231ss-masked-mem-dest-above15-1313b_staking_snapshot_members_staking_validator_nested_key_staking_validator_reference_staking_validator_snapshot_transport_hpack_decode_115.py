import struct, sys, unittest
from fractions import Fraction
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
MODULES = [staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115]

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

def f32bits(x): return struct.unpack("<I", struct.pack("<f", x))[0]
UPPER = 0xA5A5000000000001A5A5000000000000
D = 1.000244140625; S = -2.5; M = 0.75
def model(kind, d=D, s=S, m=M):
    d, s, m = Fraction(d), Fraction(s), Fraction(m)
    exact = -(d * m) - s if kind == 0 else -(s * d) - m if kind == 1 else -(s * m) - d
    return UPPER | f32bits(float(exact))

class MaskedMemDestAbove15Vfnmsub132ssVfnmsub213ssVfnmsub231ss(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x55, 0x0A, 0x9F, 0x48, 0x02], "vfnmsub132ss", 17, ("m", 0, None, 1, 8, False), 4, 2 | 5 << 8, 7),
                    ([0x62, 0x22, 0x2D, 0x83, 0xAF, 0x4C, 0x81, 0x04], "vfnmsub213ss", 25, ("m", 1, 8, 4, 16, False), 4, 3 | 8 | 64 | 26 << 8, 8),
                    ([0x62, 0x62, 0x0D, 0x87, 0xBF, 0x38], "vfnmsub231ss", 31, ("m", 0, None, 1, 0, False), 4, 7 | 8 | 128 | 30 << 8, 6),
                    ([0x62, 0x62, 0x0D, 0x07, 0x9F, 0x38], "vfnmsub132ss", 31, ("m", 0, None, 1, 0, False), 4, 7 | 30 << 8, 6),
                    ([0x62, 0xE2, 0x55, 0x0A, 0xAF, 0x48, 0x02], "vfnmsub213ss", 17, ("m", 0, None, 1, 8, False), 4, 2 | 64 | 5 << 8, 7),
                    ([0x62, 0x22, 0x2D, 0x03, 0xBF, 0x4C, 0x81, 0x04], "vfnmsub231ss", 25, ("m", 1, 8, 4, 16, False), 4, 3 | 128 | 26 << 8, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0x62, 0x0D, 0x87, 0xBF, 0x38]
                bad = []
                for idx, val in [(1, 0x72), (1, 0x63), (1, 0x60), (1, 0x61),
                                 (2, 0x8D), (2, 0x09), (2, 0x84), (2, 0x86),
                                 (3, 0x97), (3, 0xA7), (3, 0xB7), (3, 0xC7),
                                 (3, 0xE7), (3, 0xF7), (3, 0x80),
                                 (4, 0x9D), (4, 0xAD), (4, 0xBD), (4, 0x99),
                                 (4, 0x9E), (4, 0x9C),
                                 (5, 0xF8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for kind, opc in enumerate((0x9F, 0xAF, 0xBF)):
                    old = UPPER | f32bits(D)
                    m = machine(mod, zmm={31: old | (0xFF << 200), 30: f32bits(S)},
                                k={7: 1}, mem={0: (4, f32bits(M))})
                    m.step(dec(mod, [0x62, 0x62, 0x0D, 0x07, opc, 0x38]))
                    self.assertEqual(m.zmm[31], model(kind))
                    self.assertEqual(m.xmm[31], model(kind))
                    m = machine(mod, zmm={31: old, 30: f32bits(S)},
                                k={7: 0}, mem={0: (4, f32bits(M))})
                    m.step(dec(mod, [0x62, 0x62, 0x0D, 0x07, opc, 0x38]))
                    self.assertEqual(m.zmm[31], old)
                    m = machine(mod, zmm={31: old, 30: f32bits(S)},
                                k={7: 2}, mem={0: (4, f32bits(M))})
                    m.step(dec(mod, [0x62, 0x62, 0x0D, 0x87, opc, 0x38]))
                    self.assertEqual(m.zmm[31], UPPER)
                    m = machine(mod, zmm={17: old, 5: f32bits(-D)},
                                k={2: 1}, mem={8: (4, f32bits(-1.0))})
                    m.step(dec(mod, [0x62, 0xE2, 0x55, 0x0A, opc, 0x48, 0x02]))
                    self.assertEqual(m.zmm[17], model(kind, D, -D, -1.0))
if __name__ == "__main__":
    unittest.main()
