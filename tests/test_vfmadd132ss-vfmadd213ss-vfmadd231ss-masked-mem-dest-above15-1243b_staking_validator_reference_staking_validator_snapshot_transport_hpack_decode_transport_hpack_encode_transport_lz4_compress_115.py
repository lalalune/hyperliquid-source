import struct, sys, unittest
from fractions import Fraction
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
MODULES = [staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115]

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
UPPER = (0xD0000001 << 32) | (0xD0000002 << 64) | (0xD0000003 << 96)
def model(kind, d, s, m, maskbit, zero):
    if maskbit:
        d, s, m = Fraction(d), Fraction(s), Fraction(m)
        exact = d * m + s if kind == 0 else s * d + m if kind == 1 else s * m + d
        bits = struct.unpack("<I", struct.pack("<f", float(exact)))[0]
    elif zero:
        bits = 0
    else:
        bits = f32bits(d)
    return UPPER | bits

class MaskedMemDestAbove15Vfmadd132ssVfmadd213ssVfmadd231ss(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x55, 0x0A, 0x99, 0x48, 0x08], "vfmadd132ss", 17, ("m", 0, None, 1, 32, False), 16, 2 | 5 << 8, 7),
                    ([0x62, 0x22, 0x2D, 0x83, 0xA9, 0x4C, 0x81, 0x10], "vfmadd213ss", 25, ("m", 1, 8, 4, 64, False), 16, 3 | 8 | 64 | 26 << 8, 8),
                    ([0x62, 0x62, 0x0D, 0x87, 0xB9, 0x38], "vfmadd231ss", 31, ("m", 0, None, 1, 0, False), 16, 7 | 8 | 128 | 30 << 8, 6),
                    ([0x62, 0xE2, 0x55, 0x0A, 0x99, 0x48, 0x10], "vfmadd132ss", 17, ("m", 0, None, 1, 64, False), 16, 2 | 5 << 8, 7),
                    ([0x62, 0x62, 0x0D, 0x07, 0xA9, 0x38], "vfmadd213ss", 31, ("m", 0, None, 1, 0, False), 16, 7 | 64 | 30 << 8, 6),
                    ([0x62, 0xE2, 0x55, 0x0A, 0xB9, 0x48, 0x08], "vfmadd231ss", 17, ("m", 0, None, 1, 32, False), 16, 2 | 128 | 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x55, 0x0A, 0xB9, 0x48, 0x08]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE0), (1, 0xE1),
                                 (2, 0xD5), (2, 0x51), (2, 0x54), (2, 0x56),
                                 (3, 0x1A), (3, 0x08), (3, 0x2A), (3, 0x4A),
                                 (3, 0x6A), (4, 0x98), (4, 0x9A), (4, 0x9B),
                                 (4, 0x19), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for kind, opc in enumerate((0x99, 0xA9, 0xB9)):
                    for d, s, mv in [(1.5, -2.0, 0.25),
                                     (1.000244140625, -1.00048828125, 1.000244140625)]:
                        for mask, z in [(1, 0), (0xFFFF, 1), (0, 0), (0xFFFE, 0), (0, 1)]:
                            m = machine(mod, zmm={17: UPPER | f32bits(d) | (0xFF << 200),
                                                  5: f32bits(s)},
                                        k={2: mask}, mem={32: (4, f32bits(mv))})
                            m.step(dec(mod, [0x62, 0xE2, 0x55, 0x0A | (z << 7), opc, 0x48, 0x08]))
                            want = model(kind, d, s, mv, mask & 1, bool(z))
                            self.assertEqual(m.zmm[17], want)
                            self.assertEqual(m.xmm[17], want)
                    m = machine(mod, zmm={31: UPPER | f32bits(1.5), 30: f32bits(-2.0)},
                                k={7: 1}, mem={0: (4, f32bits(0.25))})
                    m.step(dec(mod, [0x62, 0x62, 0x0D, 0x87, opc, 0x38]))
                    self.assertEqual(m.zmm[31], model(kind, 1.5, -2.0, 0.25, 1, True))
if __name__ == "__main__":
    unittest.main()
