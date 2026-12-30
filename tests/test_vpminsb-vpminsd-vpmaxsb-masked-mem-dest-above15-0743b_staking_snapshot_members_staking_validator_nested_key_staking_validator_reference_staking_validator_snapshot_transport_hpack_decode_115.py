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
SRCB = [0x80, 0x7F, 0xFF, 0x01, 0x00, 0x40, 0xC0, 0xFE] * 8
MEMB = [0x7F, 0x80, 0x01, 0xFF, 0x00, 0xBF, 0x3F, 0x02] * 8
OLDB = [0xA5, 0x5A, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66] * 8
SRCD = [0x80000000, 0x7FFFFFFF, 0xFFFFFFFF, 1, 0, 0x40000000, 0xC0000000, 0xFFFFFFFE] * 2
MEMD = [0x7FFFFFFF, 0x80000000, 1, 0xFFFFFFFF, 0, 0xBFFFFFFF, 0x3FFFFFFF, 2] * 2
OLDD = [0xA5A5A5A5, 0x5A5A5A5A, 0x11111111, 0x22222222, 0x33333333, 0x44444444, 0x55555555, 0x66666666] * 2

def packb(vals): return sum(v << (8 * i) for i, v in enumerate(vals))
def packd(vals): return sum(v << (32 * i) for i, v in enumerate(vals))

def signed(v, bits):
    return v - (1 << bits) if v >> (bits - 1) & 1 else v

def model(kind, mask, lanes, zero):
    src, mem, old = (SRCD, MEMD, OLDD) if kind == 1 else (SRCB, MEMB, OLDB)
    bits = 32 if kind == 1 else 8
    out = []
    for i in range(lanes):
        if (mask >> i) & 1:
            a, b = src[i], mem[i]
            if kind == 2:
                out.append(a if signed(a, bits) >= signed(b, bits) else b)
            else:
                out.append(a if signed(a, bits) <= signed(b, bits) else b)
        elif zero:
            out.append(0)
        else:
            out.append(old[i])
    return packd(out) if kind == 1 else packb(out)

class MaskedMemDestAbove15VpminsbVpminsdVpmaxsb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x6D, 0x02, 0x38, 0x48, 0x04], "vpminsb", 17, ("m", 0, None, 1, 64, False), 16, 2 | 18 << 8, 7),
                    ([0x62, 0x22, 0x2D, 0xA3, 0x39, 0x4C, 0x81, 0x02], "vpminsd", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 64 | 26 << 8, 8),
                    ([0x62, 0x62, 0x0D, 0xC7, 0x3C, 0x38], "vpmaxsb", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 128 | 30 << 8, 6),
                    ([0x62, 0xE2, 0x7D, 0x09, 0x38, 0x00], "vpminsb", 16, ("m", 0, None, 1, 0, False), 16, 1, 6),
                    ([0x62, 0xE2, 0x55, 0x2A, 0x39, 0x48, 0x01], "vpminsd", 17, ("m", 0, None, 1, 32, False), 32, 2 | 16 | 64 | 5 << 8, 7),
                    ([0x62, 0xE2, 0x55, 0x4A, 0x3C, 0x48, 0x01], "vpmaxsb", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 128 | 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x6D, 0x02, 0x38, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (1, 0xE0),
                                 (2, 0xED), (2, 0x6C), (2, 0x6E), (2, 0x6F), (2, 0x69),
                                 (3, 0x12), (3, 0x00), (3, 0x62),
                                 (4, 0x3A), (4, 0x3D), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpminsb xmm17{k2=0xA5A5}, xmm18, [rax+64] merging per byte
                m = machine(mod, zmm={17: packb(OLDB[:16]) | (0xFF << 200), 18: packb(SRCB[:16])},
                            k={2: 0xA5A5}, mem={64: (16, packb(MEMB[:16]))})
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0x02, 0x38, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(0, 0xA5A5, 16, False))
                self.assertEqual(m.xmm[17], model(0, 0xA5A5, 16, False))
                # vpminsd ymm25{k3=0xA}{z}, ymm26, SIB mem zeroing per dword
                m = machine(mod, zmm={25: packd(OLDD[:8]), 26: packd(SRCD[:8])},
                            k={3: 0xA}, regs={1: 0, 8: 0}, mem={64: (32, packd(MEMD[:8]))})
                m.step(dec(mod, [0x62, 0x22, 0x2D, 0xA3, 0x39, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], model(1, 0xA, 8, True))
                # vpmaxsb zmm31{k7}{z}, zmm30, [rax] zeroing per byte
                mask64 = 0xA5A5A5A5A5A5A5A5
                m = machine(mod, zmm={31: packb(OLDB), 30: packb(SRCB)},
                            k={7: mask64}, mem={0: (64, packb(MEMB))})
                m.step(dec(mod, [0x62, 0x62, 0x0D, 0xC7, 0x3C, 0x38]))
                self.assertEqual(m.zmm[31], model(2, mask64, 64, True))
                # vpminsb xmm16{k1=0xFF}, xmm0, [rax] merging dest16 src0
                m = machine(mod, zmm={16: packb(OLDB[:16]), 0: packb(SRCB[:16])},
                            k={1: 0xFF}, mem={0: (16, packb(MEMB[:16]))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x09, 0x38, 0x00]))
                self.assertEqual(m.zmm[16], model(0, 0xFF, 16, False))
                # vpminsd ymm17{k2=0x5A}, ymm5, [rax+32] merging
                m = machine(mod, zmm={17: packd(OLDD[:8]), 5: packd(SRCD[:8])},
                            k={2: 0x5A}, mem={32: (32, packd(MEMD[:8]))})
                m.step(dec(mod, [0x62, 0xE2, 0x55, 0x2A, 0x39, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(1, 0x5A, 8, False))
                # vpmaxsb zmm17{k2}, zmm5, [rax+64] merging
                m = machine(mod, zmm={17: packb(OLDB), 5: packb(SRCB)},
                            k={2: mask64}, mem={64: (64, packb(MEMB))})
                m.step(dec(mod, [0x62, 0xE2, 0x55, 0x4A, 0x3C, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(2, mask64, 64, False))
                # vpmaxsb zmm20{k5}, zmm21, rip-rel mem decode
                row = dec(mod, [0x62, 0xE2, 0x55, 0x45, 0x3C, 0x25, 0x10, 0, 0, 0])
                self.assertEqual((row.op, row.a, row.width), ("vpmaxsb", ("x", 20), 64))
if __name__ == "__main__":
    unittest.main()
