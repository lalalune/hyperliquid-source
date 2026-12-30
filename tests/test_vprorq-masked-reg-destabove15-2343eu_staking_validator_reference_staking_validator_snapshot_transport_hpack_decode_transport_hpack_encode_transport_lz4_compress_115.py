import struct, sys, unittest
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

def machine(mod, k=None, mem=None, regs=None, xmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (xmm or {}).items(): m.xmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

def ror(v, count):
    count &= 63
    return ((v >> count) | (v << ((-count) & 63))) & 0xFFFFFFFFFFFFFFFF if count else v & 0xFFFFFFFFFFFFFFFF

def model(src, old, mask, z, imm):
    return pack([ror(src[i], imm) if mask >> i & 1 else (0 if z else old[i]) for i in range(2)])

class MaskedRegDestAbove15Vprorq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF1, 0xF5, 0x02, 0x72, 0xC4, 3], 17, ("x", 4), 3 | 2 << 8, 7),
                    ([0x62, 0xB1, 0x85, 0x07, 0x72, 0xC3, 63], 31, ("x", 19), 63 | 7 << 8, 7),
                    ([0x62, 0xF1, 0xFD, 0x01, 0x72, 0xC0, 0], 16, ("x", 0), 1 << 8, 7),
                    ([0x62, 0xF1, 0xF5, 0x82, 0x72, 0xC4, 8], 17, ("x", 4), 8 | 2 << 8 | 1 << 11, 7),
                    ([0x62, 0x91, 0xBD, 0x03, 0x72, 0xC7, 1], 24, ("x", 31), 1 | 3 << 8, 7),
                    ([0x62, 0xD1, 0xB5, 0x85, 0x72, 0xC0, 17], 25, ("x", 8), 17 | 5 << 8 | 1 << 11, 7),
                    ([0x62, 0xB1, 0xDD, 0x06, 0x72, 0xC0, 64], 20, ("x", 16), 64 | 6 << 8, 7),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vprorq", ("x", a), b, 16, cc, size))
                base = [0x62, 0xF1, 0xF5, 0x02, 0x72, 0xC4, 3]
                bad = []
                for idx, val in [(1, 0xF0), (1, 0xF2), (1, 0xF3), (1, 0xE1), (1, 0xF9),
                                 (2, 0x75), (2, 0xF4), (2, 0xF6), (2, 0xF7), (2, 0xF1),
                                 (3, 0x0A), (3, 0x00), (3, 0x12), (3, 0x22), (3, 0x42), (3, 0x62),
                                 (4, 0x71), (4, 0x73), (4, 0xFF),
                                 (5, 0xCC), (5, 0xD4), (5, 0xE4), (5, 0x04), (5, 0x44)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                src = [0x123456789ABCDEF0, 0x8000000000000001]
                old = [100, 200]
                for mask in range(4):
                    m = machine(mod, k={2: mask}, xmm={17: pack(old), 4: pack(src)})
                    m.step(dec(mod, [0x62, 0xF1, 0xF5, 0x02, 0x72, 0xC4, 3]))
                    self.assertEqual(m.xmm[17], model(src, old, mask, 0, 3), mask)
                    m = machine(mod, k={2: mask}, xmm={17: pack(old), 4: pack(src)})
                    m.step(dec(mod, [0x62, 0xF1, 0xF5, 0x82, 0x72, 0xC4, 3]))
                    self.assertEqual(m.xmm[17], model(src, old, mask, 1, 3), mask)
                for imm in (0, 1, 63, 64, 255):
                    m = machine(mod, k={2: 3}, xmm={17: pack(old), 4: pack(src)})
                    m.step(dec(mod, [0x62, 0xF1, 0xF5, 0x02, 0x72, 0xC4, imm]))
                    self.assertEqual(m.xmm[17], model(src, old, 3, 0, imm), imm)
                m = machine(mod, k={2: 0x2}, xmm={17: pack(src)})
                m.step(dec(mod, [0x62, 0xB1, 0xF5, 0x02, 0x72, 0xC1, 3]))
                self.assertEqual(m.xmm[17], model(src, src, 0x2, 0, 3))
                m = machine(mod, k={5: 0x1}, xmm={25: pack(old), 8: pack(src)})
                m.step(dec(mod, [0x62, 0xD1, 0xB5, 0x85, 0x72, 0xC0, 17]))
                self.assertEqual(m.xmm[25], model(src, old, 0x1, 1, 17))
if __name__ == "__main__": unittest.main()
