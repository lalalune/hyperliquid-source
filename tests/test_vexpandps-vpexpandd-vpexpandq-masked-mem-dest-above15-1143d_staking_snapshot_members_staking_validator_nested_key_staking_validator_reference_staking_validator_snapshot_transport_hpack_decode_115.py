import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
MODULES = [staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115]

class FakeMemory:
    def __init__(self): self.mem = {}; self.reads = []
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        self.reads.append((addr, count))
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
    elem = (4, 4, 8)[kind]; ebits = 8 * elem; emask = (1 << ebits) - 1
    mv, ov = pack(MEM), pack(OLD); out = 0; j = 0
    for i in range(width // elem):
        sh = ebits * i
        if (mask >> i) & 1:
            v = mv >> (ebits * j) & emask; j += 1
        elif zero: v = 0
        else: v = ov >> sh & emask
        out |= v << sh
    return out

class MaskedMemDestAbove15VexpandpsVpexpanddVpexpandq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x7D, 0x0A, 0x88, 0x48, 0x10], "vexpandps", 17, ("m", 0, None, 1, 64, False), 16, 2, 7),
                    ([0x62, 0x22, 0x7D, 0xAB, 0x89, 0x4C, 0x81, 0x10], "vpexpandd", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 64, 8),
                    ([0x62, 0x62, 0xFD, 0xCF, 0x89, 0x38], "vpexpandq", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 128, 6),
                    ([0x62, 0xE2, 0x7D, 0x09, 0x88, 0x00], "vexpandps", 16, ("m", 0, None, 1, 0, False), 16, 1, 6),
                    ([0x62, 0xE2, 0x7D, 0x2A, 0x89, 0x48, 0x08], "vpexpandd", 17, ("m", 0, None, 1, 32, False), 32, 2 | 16 | 64, 7),
                    ([0x62, 0xE2, 0xFD, 0x4A, 0x89, 0x48, 0x08], "vpexpandq", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 128, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x7D, 0x0A, 0x88, 0x48, 0x10]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0),
                                 (2, 0xFD), (2, 0x75), (2, 0x7C), (2, 0x79), (2, 0x7E),
                                 (3, 0x1A), (3, 0x02), (3, 0x08), (3, 0x6A),
                                 (4, 0x87), (4, 0x8A), (4, 0xFF), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vexpandps xmm17{k2=0x2}, [rax+64] merging, upper zeroed, reads 1*4B compact
                m = machine(mod, zmm={17: pack(OLD[:2]) | (0xFF << 200)},
                            k={2: 0x2}, mem={64: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x0A, 0x88, 0x48, 0x10]))
                self.assertEqual(m.zmm[17], model(0, 0x2, 16, False))
                self.assertEqual(m.xmm[17], model(0, 0x2, 16, False))
                self.assertEqual(m.memory.reads, [(64, 4)])
                # vpexpandd ymm25{k3=0xA}{z}, SIB mem zeroing, reads 2*4B compact
                m = machine(mod, zmm={25: pack(OLD[:4])},
                            k={3: 0xA}, regs={1: 0, 8: 0}, mem={64: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0x22, 0x7D, 0xAB, 0x89, 0x4C, 0x81, 0x10]))
                self.assertEqual(m.zmm[25], model(1, 0xA, 32, True))
                self.assertEqual(m.memory.reads, [(64, 8)])
                # vpexpandq zmm31{k7=0xA5}{z}, [rax] zeroing, reads 4*8B compact
                m = machine(mod, zmm={31: pack(OLD)},
                            k={7: 0xA5}, mem={0: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0x62, 0xFD, 0xCF, 0x89, 0x38]))
                self.assertEqual(m.zmm[31], model(2, 0xA5, 64, True))
                self.assertEqual(m.memory.reads, [(0, 32)])
                # vexpandps xmm16{k1=0x5}, [rax] merging dest16, reads 2*4B
                m = machine(mod, zmm={16: pack(OLD[:2])},
                            k={1: 0x5}, mem={0: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x09, 0x88, 0x00]))
                self.assertEqual(m.zmm[16], model(0, 0x5, 16, False))
                self.assertEqual(m.memory.reads, [(0, 8)])
                # vpexpandd ymm17{k2=0x85}, [rax+32] merging, reads 3*4B
                m = machine(mod, zmm={17: pack(OLD[:4])},
                            k={2: 0x85}, mem={32: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x2A, 0x89, 0x48, 0x08]))
                self.assertEqual(m.zmm[17], model(1, 0x85, 32, False))
                self.assertEqual(m.memory.reads, [(32, 12)])
                # vpexpandq zmm17{k2=0x5A}, [rax+64] merging, reads 4*8B
                m = machine(mod, zmm={17: pack(OLD)},
                            k={2: 0x5A}, mem={64: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x4A, 0x89, 0x48, 0x08]))
                self.assertEqual(m.zmm[17], model(2, 0x5A, 64, False))
                self.assertEqual(m.memory.reads, [(64, 32)])
                # vexpandps zmm17{k2=0xA5A5} merging full-width mask, reads 8*4B
                m = machine(mod, zmm={17: pack(OLD)},
                            k={2: 0xA5A5}, mem={64: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x4A, 0x88, 0x48, 0x10]))
                self.assertEqual(m.zmm[17], model(0, 0xA5A5, 64, False))
                self.assertEqual(m.memory.reads, [(64, 32)])
                # mask selecting nothing: merging keeps old, no memory read
                m = machine(mod, zmm={17: pack(OLD[:2])},
                            k={2: 0x0}, mem={64: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x0A, 0x88, 0x48, 0x10]))
                self.assertEqual(m.zmm[17], model(0, 0x0, 16, False))
                self.assertEqual(m.memory.reads, [])
                # vpexpandq zmm20{k5=0xFF}, rip-rel mem (decode check)
                row = dec(mod, [0x62, 0xE2, 0xFD, 0x4D, 0x89, 0x25, 0x10, 0, 0, 0])
                self.assertEqual((row.op, row.a, row.width), ("vpexpandq", ("x", 20), 64))
if __name__ == "__main__":
    unittest.main()
