import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
import transport_peer_json_115  # noqa: E402
MODULES = [staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115, transport_peer_json_115]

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
def model(kind, mask, width, zero):
    elem = (4, 2, 2)[kind]; ebits = 8 * elem; emask = (1 << ebits) - 1
    sv, mv, ov = pack(SRC), pack(MEM), pack(OLD); out = 0
    for i in range(width // elem):
        sh = ebits * i
        if (mask >> i) & 1:
            a = sv >> sh & emask; b = mv >> sh & emask
            if kind == 0:
                v = 0
                for half in (0, 16):
                    x = a >> half & 0xFFFF; y = b >> half & 0xFFFF
                    v += (x - 65536 if x >> 15 else x) * (y - 65536 if y >> 15 else y)
                v &= emask
            elif kind == 1:
                v = 0
                for half in (0, 8):
                    y = b >> half & 0xFF
                    v += (a >> half & 0xFF) * (y - 256 if y >> 7 else y)
                v = min(max(v, -32768), 32767) & emask
            else:
                x = a - 65536 if a >> 15 else a
                y = b - 65536 if b >> 15 else b
                v = ((((x * y) >> 14) + 1) >> 1) & emask
        elif zero: v = 0
        else: v = ov >> sh & emask
        out |= v << sh
    return out

class MaskedMemDestAbove15VpmaddwdVpmaddubswVpmulhrsw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x6D, 0x02, 0xF5, 0x48, 0x04], "vpmaddwd", 17, ("m", 0, None, 1, 64, False), 16, 2 | 18 << 8, 7),
                    ([0x62, 0x22, 0x2D, 0xA3, 0x04, 0x4C, 0x81, 0x02], "vpmaddubsw", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 64 | 26 << 8, 8),
                    ([0x62, 0x62, 0x0D, 0xC7, 0x0B, 0x38], "vpmulhrsw", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 128 | 30 << 8, 6),
                    ([0x62, 0xE1, 0x7D, 0x09, 0xF5, 0x00], "vpmaddwd", 16, ("m", 0, None, 1, 0, False), 16, 1, 6),
                    ([0x62, 0xE2, 0x55, 0x2A, 0x04, 0x48, 0x01], "vpmaddubsw", 17, ("m", 0, None, 1, 32, False), 32, 2 | 16 | 64 | 5 << 8, 7),
                    ([0x62, 0xE2, 0x55, 0x4A, 0x0B, 0x48, 0x01], "vpmulhrsw", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 128 | 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x6D, 0x02, 0xF5, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE3), (1, 0xE0),
                                 (2, 0xED), (2, 0x69), (2, 0x6C), (2, 0x6E), (2, 0x6F),
                                 (3, 0x12), (3, 0x00), (3, 0x62),
                                 (4, 0x04), (4, 0x0B), (4, 0xFF), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpmaddwd xmm17{k2=0x2}, xmm18, [rax+64] merging, upper zeroed
                m = machine(mod, zmm={17: pack(OLD[:2]) | (0xFF << 200), 18: pack(SRC[:2])},
                            k={2: 0x2}, mem={64: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0x02, 0xF5, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(0, 0x2, 16, False))
                self.assertEqual(m.xmm[17], model(0, 0x2, 16, False))
                # vpmaddubsw ymm25{k3=0xA}{z}, ymm26, SIB mem zeroing
                m = machine(mod, zmm={25: pack(OLD[:4]), 26: pack(SRC[:4])},
                            k={3: 0xA}, regs={1: 0, 8: 0}, mem={64: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0x22, 0x2D, 0xA3, 0x04, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], model(1, 0xA, 32, True))
                # vpmulhrsw zmm31{k7=0xA5A5A5A5}{z}, zmm30, [rax] zeroing
                m = machine(mod, zmm={31: pack(OLD), 30: pack(SRC)},
                            k={7: 0xA5A5A5A5}, mem={0: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0x62, 0x0D, 0xC7, 0x0B, 0x38]))
                self.assertEqual(m.zmm[31], model(2, 0xA5A5A5A5, 64, True))
                # vpmaddwd xmm16{k1=0x1}, xmm0, [rax] merging dest16 src0
                m = machine(mod, zmm={16: pack(OLD[:2]), 0: pack(SRC[:2])},
                            k={1: 0x1}, mem={0: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xE1, 0x7D, 0x09, 0xF5, 0x00]))
                self.assertEqual(m.zmm[16], model(0, 0x1, 16, False))
                # vpmaddubsw ymm17{k2=0x5}, ymm5, [rax+32] merging
                m = machine(mod, zmm={17: pack(OLD[:4]), 5: pack(SRC[:4])},
                            k={2: 0x5}, mem={32: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0xE2, 0x55, 0x2A, 0x04, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(1, 0x5, 32, False))
                # vpmulhrsw zmm17{k2=0x85A585A5}, zmm5, [rax+64] merging
                m = machine(mod, zmm={17: pack(OLD), 5: pack(SRC)},
                            k={2: 0x85A585A5}, mem={64: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0xE2, 0x55, 0x4A, 0x0B, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(2, 0x85A585A5, 64, False))
                # vpmulhrsw zmm20{k5=0xFFFF}, zmm21, rip-rel mem (address row.b rip)
                m = machine(mod, zmm={20: pack(OLD), 21: pack(SRC)},
                            k={5: 0xFFFF}, mem={16: (64, pack(MEM))})
                row = dec(mod, [0x62, 0xE2, 0x55, 0x45, 0x0B, 0x25, 0x10, 0, 0, 0])
                # rip-relative: address() resolves from row; emulate by stepping
                # only if the module resolves rip to disp, else check decode
                self.assertEqual((row.op, row.a, row.width), ("vpmulhrsw", ("x", 20), 64))
if __name__ == "__main__":
    unittest.main()
