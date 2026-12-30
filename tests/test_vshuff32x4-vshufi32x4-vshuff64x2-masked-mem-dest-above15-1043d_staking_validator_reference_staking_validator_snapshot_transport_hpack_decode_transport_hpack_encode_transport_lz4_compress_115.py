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

def pack(vals): return sum(v << (64 * i) for i, v in enumerate(vals))
SRC = [0x1111111111111111 * (i + 1) for i in range(8)]
MEM = [0x2222222222222222 * (i + 1) & ((1 << 64) - 1) for i in range(8)]
OLD = [0xA5A5A5A5A5A5A5A5 ^ (i * 0x0101010101010101) for i in range(8)]
def model(kind, mask, width, zero, imm):
    elem = (4, 4, 8)[kind]; ebits = 8 * elem; emask = (1 << ebits) - 1
    sv, mv, ov = pack(SRC), pack(MEM), pack(OLD)
    if width == 64:
        picks = [(sv, imm & 3), (sv, imm >> 2 & 3), (mv, imm >> 4 & 3), (mv, imm >> 6 & 3)]
    else:
        picks = [(sv, imm & 1), (mv, imm >> 1 & 1)]
    shuffled = 0
    for ci, (vec, sel) in enumerate(picks):
        shuffled |= (vec >> (128 * sel) & ((1 << 128) - 1)) << (128 * ci)
    out = 0
    for i in range(width // elem):
        sh = ebits * i
        if (mask >> i) & 1: v = shuffled >> sh & emask
        elif zero: v = 0
        else: v = ov >> sh & emask
        out |= v << sh
    return out

class MaskedMemDestAbove15Vshuff32x4Vshufi32x4Vshuff64x2(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0x6D, 0x42, 0x23, 0x48, 0x01, 0x1B], "vshuff32x4", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 18 << 8 | 0x1B << 13, 8),
                    ([0x62, 0x23, 0x2D, 0xA3, 0x43, 0x4C, 0x81, 0x02, 0xE4], "vshufi32x4", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 64 | 26 << 8 | 0xE4 << 13, 9),
                    ([0x62, 0x63, 0x8D, 0xC7, 0x23, 0x38, 0x93], "vshuff64x2", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 128 | 30 << 8 | 0x93 << 13, 7),
                    ([0x62, 0xE3, 0x55, 0x2A, 0x23, 0x48, 0x01, 0x00], "vshuff32x4", 17, ("m", 0, None, 1, 32, False), 32, 2 | 16 | 5 << 8, 8),
                    ([0x62, 0xE3, 0x55, 0x4A, 0x43, 0x48, 0x01, 0xFF], "vshufi32x4", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 64 | 5 << 8 | 0xFF << 13, 8),
                    ([0x62, 0xE3, 0xD5, 0x2A, 0x23, 0x48, 0x01, 0x55], "vshuff64x2", 17, ("m", 0, None, 1, 32, False), 32, 2 | 16 | 128 | 5 << 8 | 0x55 << 13, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE3, 0x6D, 0x42, 0x23, 0x48, 0x01, 0x1B]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0),
                                 (2, 0x6C), (2, 0x69), (2, 0x6E), (2, 0x6F),
                                 (3, 0x02), (3, 0x00), (3, 0x62), (3, 0x52), (3, 0x40),
                                 (4, 0x24), (4, 0xFF), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                b = list(base); b[2] = 0xED; b[4] = 0x43; bad.append(b)  # vshufi64x2 W1/43
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, zmm={17: pack(OLD), 18: pack(SRC)},
                            k={2: 0xA5A5}, mem={64: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0xE3, 0x6D, 0x42, 0x23, 0x48, 0x01, 0x1B]))
                self.assertEqual(m.zmm[17], model(0, 0xA5A5, 64, False, 0x1B))
                self.assertEqual(m.xmm[17], model(0, 0xA5A5, 64, False, 0x1B) & ((1 << 128) - 1))
                m = machine(mod, zmm={25: pack(OLD[:4]) | (0xFF << 200), 26: pack(SRC[:4])},
                            k={3: 0xA5}, regs={1: 0, 8: 0}, mem={64: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0x23, 0x2D, 0xA3, 0x43, 0x4C, 0x81, 0x02, 0xE4]))
                self.assertEqual(m.zmm[25], model(1, 0xA5, 32, True, 0xE4))
                m = machine(mod, zmm={31: pack(OLD), 30: pack(SRC)},
                            k={7: 0xA5}, mem={0: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0x63, 0x8D, 0xC7, 0x23, 0x38, 0x93]))
                self.assertEqual(m.zmm[31], model(2, 0xA5, 64, True, 0x93))
                m = machine(mod, zmm={17: pack(OLD[:4]), 5: pack(SRC[:4])},
                            k={2: 0x3C}, mem={32: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0xE3, 0x55, 0x2A, 0x23, 0x48, 0x01, 0x00]))
                self.assertEqual(m.zmm[17], model(0, 0x3C, 32, False, 0x00))
                m = machine(mod, zmm={17: pack(OLD), 5: pack(SRC)},
                            k={2: 0x85A5}, mem={64: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0xE3, 0x55, 0x4A, 0x43, 0x48, 0x01, 0xFF]))
                self.assertEqual(m.zmm[17], model(1, 0x85A5, 64, False, 0xFF))
                m = machine(mod, zmm={17: pack(OLD[:4]), 5: pack(SRC[:4])},
                            k={2: 0x5}, mem={32: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0xE3, 0xD5, 0x2A, 0x23, 0x48, 0x01, 0x55]))
                self.assertEqual(m.zmm[17], model(2, 0x5, 32, False, 0x55))
                row = dec(mod, [0x62, 0xE3, 0xD5, 0x45, 0x23, 0x25, 0x10, 0, 0, 0, 0x1B])
                self.assertEqual((row.op, row.a, row.width, row.size), ("vshuff64x2", ("x", 20), 64, 11))
if __name__ == "__main__":
    unittest.main()
