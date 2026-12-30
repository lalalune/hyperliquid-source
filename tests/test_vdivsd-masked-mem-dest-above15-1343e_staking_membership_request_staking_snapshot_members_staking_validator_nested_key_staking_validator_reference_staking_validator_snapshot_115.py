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
def model(d, s, mem, mask, zero, src_upper):
    if mask & 1:
        bits = struct.unpack("<Q", struct.pack("<d", float(Fraction(s) / Fraction(mem))))[0]
    elif zero:
        bits = 0
    else:
        bits = f64bits(d)
    return bits | (f64bits(src_upper) << 64)

class MaskedMemDestAbove15Vdivsd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0xD7, 0x0A, 0x5E, 0x48, 0x04], "vdivsd", 17, ("m", 0, None, 1, 32, False), 8, 2 | 5 << 8, 7),
                    ([0x62, 0x21, 0xAF, 0x83, 0x5E, 0x4C, 0x81, 0x08], "vdivsd", 25, ("m", 1, 8, 4, 64, False), 8, 3 | 8 | 26 << 8, 8),
                    ([0x62, 0x61, 0x8F, 0x87, 0x5E, 0x38], "vdivsd", 31, ("m", 0, None, 1, 0, False), 8, 7 | 8 | 30 << 8, 6),
                    ([0x62, 0xE1, 0xD7, 0x0A, 0x5E, 0x48, 0x01], "vdivsd", 17, ("m", 0, None, 1, 8, False), 8, 2 | 5 << 8, 7),
                    ([0x62, 0x61, 0x8F, 0x07, 0x5E, 0x38], "vdivsd", 31, ("m", 0, None, 1, 0, False), 8, 7 | 30 << 8, 6),
                    ([0x62, 0xE1, 0xD7, 0x0A, 0x5E, 0x48, 0x02], "vdivsd", 17, ("m", 0, None, 1, 16, False), 8, 2 | 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0xD7, 0x0A, 0x5E, 0x48, 0x02]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE3),
                                 (2, 0x57), (2, 0xD3), (2, 0xD4), (2, 0xD5), (2, 0xD6),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08),
                                 (4, 0x59), (4, 0x5C), (4, 0x16),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                d = s = 1.00000095367431640625
                old = f64bits(d) | (f64bits(9.5) << 64) | (0xFF << 300)
                src = f64bits(s) | (f64bits(3.5) << 64)
                for mask, zero in [(1, False), (0, False), (0, True), (0xFE, True), (0xFF, True)]:
                    p2 = 0x87 if zero else 0x07
                    m = machine(mod, zmm={31: old, 30: src},
                                k={7: mask}, mem={0: (8, f64bits(0.5))})
                    m.step(dec(mod, [0x62, 0x61, 0x8F, p2, 0x5E, 0x38]))
                    want = model(d, s, 0.5, mask, zero, 3.5)
                    self.assertEqual(m.zmm[31], want)
                    self.assertEqual(m.xmm[31], want)
                m = machine(mod, zmm={17: f64bits(2.5) | (f64bits(9.5) << 64),
                                      5: f64bits(-1.5) | (f64bits(-7.25) << 64)},
                            k={2: 1}, mem={32: (8, f64bits(4.0))})
                m.step(dec(mod, [0x62, 0xE1, 0xD7, 0x0A, 0x5E, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(2.5, -1.5, 4.0, 1, False, -7.25))
                inf = float("inf"); nan = float("nan")
                for s_val, mem_val, want_bits in [(1.0, 0.0, 0x7FF0000000000000), (-1.0, 0.0, 0xFFF0000000000000), (1.0, -0.0, 0xFFF0000000000000), (0.0, 0.0, 0xFFF8000000000000), (inf, inf, 0xFFF8000000000000), (1.0, inf, 0), (-1.0, inf, 0x8000000000000000), (inf, 2.0, 0x7FF0000000000000), (nan, 2.0, 0x7FF8000000000000), (2.0, nan, 0x7FF8000000000000), (0.0, -2.0, 0x8000000000000000), (-0.0, 2.0, 0x8000000000000000)]:
                    m = machine(mod, zmm={31: f64bits(2.5) | (f64bits(9.5) << 64), 30: f64bits(s_val) | (f64bits(3.5) << 64)}, k={7: 1}, mem={0: (8, f64bits(mem_val))})
                    m.step(dec(mod, [0x62, 0x61, 0x8F, 0x07, 0x5E, 0x38]))
                    self.assertEqual(m.zmm[31], want_bits | (f64bits(3.5) << 64))
if __name__ == "__main__":
    unittest.main()
