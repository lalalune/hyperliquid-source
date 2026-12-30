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
SRC = [0xF0F0F0F0F0F0F0F0 ^ (i * 0x1111111111111111) for i in range(8)]
MEM = [0x0FF00FF00FF00FF0 ^ (i * 0x0101010101010101) for i in range(8)]
OLD = [0xA5A5A5A5A5A5A5A5 ^ (i * 0x0101010101010101) for i in range(8)]

def model(mask, width, zero):
    mv, ov = pack(MEM), pack(OLD); out = 0; emask = (1 << 64) - 1
    for i in range(width // 8):
        sh = 64 * i
        if (mask >> i) & 1:
            b = mv >> sh & emask; v = 64 - b.bit_length() if b else 64
        elif zero: v = 0
        else: v = ov >> sh & emask
        out |= v << sh
    return out

def model_test(kind, width):
    elem = 4 if kind == 1 else 8; ebits = 8 * elem; emask = (1 << ebits) - 1
    sv, mv = pack(SRC), pack(MEM); out = 0
    for i in range(width // elem):
        sh = ebits * i
        if (sv >> sh & emask) & (mv >> sh & emask) == 0: out |= 1 << i
    return out

class MemVplzcntqVptestnmdVptestnmq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xFD, 0x0A, 0x44, 0x48, 0x04], "vplzcntq", ("x", 17), ("m", 0, None, 1, 64, False), 16, 2, 7),
                    ([0x62, 0x22, 0xFD, 0xAB, 0x44, 0x4C, 0x81, 0x02], "vplzcntq", ("x", 25), ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16, 8),
                    ([0x62, 0x62, 0xFD, 0xCF, 0x44, 0x38], "vplzcntq", ("x", 31), ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32, 6),
                    ([0x62, 0xF2, 0x6E, 0x00, 0x27, 0x50, 0x04], "vptestnmd", ("k", 2), ("m", 0, None, 1, 64, False), 16, 64 | 18 << 8, 7),
                    ([0x62, 0xF2, 0xDE, 0x40, 0x27, 0x68, 0x01], "vptestnmq", ("k", 5), ("m", 0, None, 1, 64, False), 64, 32 | 128 | 20 << 8, 7),
                    ([0x62, 0xF2, 0x6E, 0x20, 0x27, 0x10], "vptestnmd", ("k", 2), ("m", 0, None, 1, 0, False), 32, 16 | 64 | 18 << 8, 6),
                    ([0x62, 0xE2, 0xFD, 0x2A, 0x44, 0x48, 0x01], "vplzcntq", ("x", 17), ("m", 0, None, 1, 32, False), 32, 2 | 16, 7),
                    ([0x62, 0xF2, 0xD6, 0x08, 0x27, 0x08], "vptestnmq", ("k", 1), ("m", 0, None, 1, 0, False), 16, 128 | 5 << 8, 6),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, a, b, width, cc, size))
                base = [0x62, 0xE2, 0xFD, 0x0A, 0x44, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0),
                                 (2, 0x7D), (2, 0xFC), (2, 0xFE), (2, 0xF9), (2, 0xF5),
                                 (3, 0x1A), (3, 0x02), (3, 0x6A), (3, 0x08),
                                 (4, 0x45), (4, 0xFF), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                tbase = [0x62, 0xF2, 0x6E, 0x00, 0x27, 0x50, 0x04]
                for idx, val in [(1, 0xE2), (1, 0x72), (1, 0xF3), (1, 0xF1),
                                 (2, 0x6D), (2, 0x6F), (2, 0x6A),
                                 (3, 0x01), (3, 0x80), (3, 0x10), (3, 0x60),
                                 (4, 0x26), (4, 0xFF), (5, 0xD0)]:
                    b = list(tbase); b[idx] = val; bad.append(b)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vplzcntq xmm17{k2=0x2}, [rax+64] merging, upper zeroed
                m = machine(mod, zmm={17: pack(OLD[:2]) | (0xFF << 200)},
                            k={2: 0x2}, mem={64: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x0A, 0x44, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(0x2, 16, False))
                self.assertEqual(m.xmm[17], model(0x2, 16, False))
                # vplzcntq ymm25{k3=0xA}{z}, SIB mem zeroing
                m = machine(mod, zmm={25: pack(OLD[:4])},
                            k={3: 0xA}, regs={1: 0, 8: 0}, mem={64: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0x22, 0xFD, 0xAB, 0x44, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], model(0xA, 32, True))
                # vplzcntq zmm31{k7=0xA5}{z}, [rax] zeroing
                m = machine(mod, zmm={31: pack(OLD)},
                            k={7: 0xA5}, mem={0: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0x62, 0xFD, 0xCF, 0x44, 0x38]))
                self.assertEqual(m.zmm[31], model(0xA5, 64, True))
                # vplzcntq ymm17{k2=0x5}, [rax+32] merging
                m = machine(mod, zmm={17: pack(OLD[:4])},
                            k={2: 0x5}, mem={32: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x2A, 0x44, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(0x5, 32, False))
                # vptestnmd k2, xmm18, [rax+64]
                m = machine(mod, zmm={18: pack(SRC[:2])}, k={2: 0xFF},
                            mem={64: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xF2, 0x6E, 0x00, 0x27, 0x50, 0x04]))
                self.assertEqual(m.k[2], model_test(1, 16))
                # vptestnmq k5, zmm20, [rax+64]
                m = machine(mod, zmm={20: pack(SRC)}, k={5: 0xFF},
                            mem={64: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0xF2, 0xDE, 0x40, 0x27, 0x68, 0x01]))
                self.assertEqual(m.k[5], model_test(2, 64))
                # vptestnmd k2, ymm18, [rax]
                m = machine(mod, zmm={18: pack(SRC[:4])}, k={2: 0xFF},
                            mem={0: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0xF2, 0x6E, 0x20, 0x27, 0x10]))
                self.assertEqual(m.k[2], model_test(1, 32))
                # vptestnmq k1, xmm5, [rax]
                m = machine(mod, zmm={5: pack(SRC[:2])}, k={1: 0xFF},
                            mem={0: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xF2, 0xD6, 0x08, 0x27, 0x08]))
                self.assertEqual(m.k[1], model_test(2, 16))
                # vplzcntq zmm20{k5}, rip-rel mem decode
                row = dec(mod, [0x62, 0xE2, 0xFD, 0x4D, 0x44, 0x25, 0x10, 0, 0, 0])
                self.assertEqual((row.op, row.a, row.width), ("vplzcntq", ("x", 20), 64))
if __name__ == "__main__":
    unittest.main()
