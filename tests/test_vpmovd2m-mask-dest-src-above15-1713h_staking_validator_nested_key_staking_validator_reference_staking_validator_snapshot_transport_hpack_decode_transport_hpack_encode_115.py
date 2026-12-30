import sys, unittest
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

def machine(mod, zmm=None, k=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def pack(ds): return sum(d << (32 * i) for i, d in enumerate(ds))
A = pack([0x80000000, 0x7FFFFFFF, 0xFFFFFFFF, 0x00000001])
B = pack([0x00000000, 0x80000000, 0x7FFFFFFF, 0xFFFFFFFF])
OLDK = (1 << 64) - 1

class MaskDestSourceAbove15Vpmovd2m(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xB2, 0x7E, 0x08, 0x39, 0xC9], 1, 17),
                    ([0x62, 0x92, 0x7E, 0x08, 0x39, 0xFF], 7, 31),
                    ([0x62, 0xB2, 0x7E, 0x08, 0x39, 0xC0], 0, 16),
                    ([0x62, 0x92, 0x7E, 0x08, 0x39, 0xD8], 3, 24),
                ]
                for raw, a, b in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.size),
                        ("vpmovd2m", ("k", a), ("x", b), 16, 6))
                base = [0x62, 0xB2, 0x7E, 0x08, 0x39, 0xC9]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xD2), (1, 0x72), (1, 0xA2), (1, 0xB3), (1, 0xB0), (1, 0xB1),
                                 (2, 0xFE), (2, 0x7C), (2, 0x7D), (2, 0x7F), (2, 0x76),
                                 (3, 0x28), (3, 0x48), (3, 0x68), (3, 0x09), (3, 0x88), (3, 0x18), (3, 0x00),
                                 (4, 0x38), (4, 0x28),
                                 (5, 0x09), (5, 0x49), (5, 0x89)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, zmm={17: A}, k={1: OLDK})
                m.step(dec(mod, [0x62, 0xB2, 0x7E, 0x08, 0x39, 0xC9]))
                self.assertEqual(m.k[1], 0b0101)
                m = machine(mod, zmm={31: B}, k={7: OLDK})
                m.step(dec(mod, [0x62, 0x92, 0x7E, 0x08, 0x39, 0xFF]))
                self.assertEqual(m.k[7], 0b1010)
                m = machine(mod, zmm={16: 0}, k={0: OLDK})
                m.step(dec(mod, [0x62, 0xB2, 0x7E, 0x08, 0x39, 0xC0]))
                self.assertEqual(m.k[0], 0)
                m = machine(mod, zmm={24: (1 << 128) - 1}, k={3: 0})
                m.step(dec(mod, [0x62, 0x92, 0x7E, 0x08, 0x39, 0xD8]))
                self.assertEqual(m.k[3], 0b1111)
                # sign-bit-only vs low bits: 0x7fffffff lanes clear, 0x80000000 set
                m = machine(mod, zmm={17: pack([0x7FFFFFFF, 0x80000000, 0x00000001, 0xFFFFFFFE])}, k={1: OLDK})
                m.step(dec(mod, [0x62, 0xB2, 0x7E, 0x08, 0x39, 0xC9]))
                self.assertEqual(m.k[1], 0b1010)
if __name__ == "__main__":
    unittest.main()
