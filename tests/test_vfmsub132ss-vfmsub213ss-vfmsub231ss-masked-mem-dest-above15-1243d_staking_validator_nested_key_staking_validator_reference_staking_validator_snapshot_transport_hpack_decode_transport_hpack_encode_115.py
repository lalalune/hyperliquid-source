import struct, sys, unittest
from fractions import Fraction
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
MODULES = [staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115]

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
UPPER = (0xA5000001 << 32) | (0xA5000002 << 64) | (0xA5000003 << 96)
def model(kind, d, s, mem, mask, zero):
    if mask & 1:
        dd, ss, mm = Fraction(d), Fraction(s), Fraction(mem)
        exact = dd * mm - ss if kind == 0 else ss * dd - mm if kind == 1 else ss * mm - dd
        lane0 = struct.unpack("<I", struct.pack("<f", float(exact)))[0]
    elif zero:
        lane0 = 0
    else:
        lane0 = f32bits(d)
    return UPPER | lane0

class MaskedMemDestAbove15Vfmsub132ssVfmsub213ssVfmsub231ss(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x55, 0x0A, 0x9B, 0x48, 0x08], "vfmsub132ss", 17, ("m", 0, None, 1, 32, False), 4, 2 | 5 << 8, 7),
                    ([0x62, 0x22, 0x2D, 0x83, 0xAB, 0x4C, 0x81, 0x10], "vfmsub213ss", 25, ("m", 1, 8, 4, 64, False), 4, 3 | 8 | 64 | 26 << 8, 8),
                    ([0x62, 0x62, 0x0D, 0x87, 0xBB, 0x38], "vfmsub231ss", 31, ("m", 0, None, 1, 0, False), 4, 7 | 8 | 128 | 30 << 8, 6),
                    ([0x62, 0x62, 0x0D, 0x07, 0x9B, 0x38], "vfmsub132ss", 31, ("m", 0, None, 1, 0, False), 4, 7 | 30 << 8, 6),
                    ([0x62, 0xE2, 0x55, 0x0A, 0xAB, 0x48, 0x08], "vfmsub213ss", 17, ("m", 0, None, 1, 32, False), 4, 2 | 64 | 5 << 8, 7),
                    ([0x62, 0xE2, 0x55, 0x0A, 0xBB, 0x48, 0x08], "vfmsub231ss", 17, ("m", 0, None, 1, 32, False), 4, 2 | 128 | 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x55, 0x0A, 0xBB, 0x48, 0x08]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE0), (1, 0xE1),
                                 (2, 0xD5), (2, 0x51), (2, 0x54), (2, 0x56),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08),
                                 (4, 0x9A), (4, 0xAA), (4, 0xBA), (4, 0x16),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        d = s = 1.000244140625; mem = -1.0
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for kind, opc in enumerate((0x9B, 0xAB, 0xBB)):
                    old = UPPER | f32bits(d) | (0xFF << 200)
                    m = machine(mod, zmm={31: old, 30: f32bits(s)},
                                k={7: 1}, mem={0: (4, f32bits(mem))})
                    m.step(dec(mod, [0x62, 0x62, 0x0D, 0x87, opc, 0x38]))
                    self.assertEqual(m.zmm[31], model(kind, d, s, mem, 1, True))
                    self.assertEqual(m.xmm[31], model(kind, d, s, mem, 1, True))
                    m = machine(mod, zmm={31: old, 30: f32bits(s)},
                                k={7: 0}, mem={0: (4, f32bits(mem))})
                    m.step(dec(mod, [0x62, 0x62, 0x0D, 0x87, opc, 0x38]))
                    self.assertEqual(m.zmm[31], model(kind, d, s, mem, 0, True))
                    m = machine(mod, zmm={31: old, 30: f32bits(s)},
                                k={7: 0}, mem={0: (4, f32bits(mem))})
                    m.step(dec(mod, [0x62, 0x62, 0x0D, 0x07, opc, 0x38]))
                    self.assertEqual(m.zmm[31], model(kind, d, s, mem, 0, False))
                    d2, s2, mem2 = 1.5, -2.0, 0.25
                    m = machine(mod, zmm={17: UPPER | f32bits(d2) | (0xFF << 200), 5: f32bits(s2)},
                                k={2: 1}, mem={32: (4, f32bits(mem2))})
                    m.step(dec(mod, [0x62, 0xE2, 0x55, 0x0A, opc, 0x48, 0x08]))
                    self.assertEqual(m.zmm[17], model(kind, d2, s2, mem2, 1, False))
if __name__ == "__main__":
    unittest.main()
