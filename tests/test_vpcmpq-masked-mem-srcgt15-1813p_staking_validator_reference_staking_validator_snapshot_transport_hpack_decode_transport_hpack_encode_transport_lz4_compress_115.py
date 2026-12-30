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
    for i, v in enumerate(vals):
        out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

def model(a_vals, b_vals, imm, mask):
    pred = imm & 7
    result = 0
    for i, (a, b) in enumerate(zip(a_vals, b_vals)):
        a = a - (1 << 64) if a >> 63 else a
        b = b - (1 << 64) if b >> 63 else b
        hit = (a == b, a < b, a <= b, False, a != b,
               not a < b, not a <= b, True)[pred]
        if hit:
            result |= 1 << i
    return result & mask & 0x3

class MaskedMemSrcGt15Vpcmpq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF3, 0xD5, 0x02, 0x1F, 0x48, 0x04, 0x01], 1, ("m", 0, None, 1, 64, False), 21 | 2 << 5 | 1 << 8, 8),
                    ([0x62, 0xB3, 0xFD, 0x07, 0x1F, 0x5C, 0x81, 0x04, 0x00], 3, ("m", 1, 8, 4, 64, False), 16 | 7 << 5, 9),
                    ([0x62, 0xF3, 0x85, 0x01, 0x1F, 0x38, 0x07], 7, ("m", 0, None, 1, 0, False), 31 | 1 << 5 | 7 << 8, 7),
                    ([0x62, 0xF3, 0xD5, 0x03, 0x1F, 0x15, 0x10, 0, 0, 0, 0x02], 2, ("m", None, None, 1, 27, False), 21 | 3 << 5 | 2 << 8, 11),
                    ([0x62, 0xF3, 0xD5, 0x04, 0x1F, 0x58, 0xFF, 0x04], 3, ("m", 0, None, 1, -16, False), 21 | 4 << 5 | 4 << 8, 8),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpcmpq", ("k", a), b, 16, cc, size))
                base = [0x62, 0xF3, 0xD5, 0x02, 0x1F, 0x48, 0x04, 0x01]
                bad = []
                for idx, val in [(1, 0x73), (1, 0xE3), (1, 0xFB), (1, 0xF2), (1, 0xF1), (1, 0xF0),
                                 (2, 0x55), (2, 0xD1), (2, 0xD4), (2, 0xD6), (2, 0xD7),
                                 (3, 0x82), (3, 0x42), (3, 0x22), (3, 0x62), (3, 0x12), (3, 0x0A), (3, 0x00),
                                 (4, 0x1E), (4, 0x3E), (4, 0x1D),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                a_vals = [0, 9223372036854775808]
                b_vals = [1, 9223372036854775807]
                for imm in list(range(8)) + [9, 0xFF, 0x40]:
                    for mask in [0, 1, 2, 3, 0xFF]:
                        m = machine(mod, k={1: 0xFFFF, 2: mask},
                                    xmm={21: pack(a_vals)}, mem={64: (16, pack(b_vals))})
                        m.step(dec(mod, [0x62, 0xF3, 0xD5, 0x02, 0x1F, 0x48, 0x04, imm]))
                        self.assertEqual(m.k[1], model(a_vals, b_vals, imm, mask),
                                         (imm, mask))
                # signed extremes / equal lanes, dest aliasing writemask
                a2 = [18446744073709551615, 0]
                b2 = [18446744073709551615, 18446744073709551615]
                for imm in range(8):
                    for preset in range(16):
                        m = machine(mod, k={1: preset},
                                    xmm={21: pack(a2)}, mem={0: (16, pack(b2))})
                        # k1{k1}, xmm21, [rax], imm
                        m.step(dec(mod, [0x62, 0xF3, 0xD5, 0x01, 0x1F, 0x08, imm]))
                        self.assertEqual(m.k[1], model(a2, b2, imm, preset),
                                         (imm, preset))
if __name__ == "__main__":
    unittest.main()
