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

DUPPER = 0xD000000000000001 << 64
SUPPER = (0x5000000000000001 << 64) | (0x50000001 << 32)
def model(dbits, sbits, mbits, maskbit, zero):
    if maskbit:
        def is_nan(b): return b >> 23 & 0xFF == 0xFF and b & 0x7FFFFF
        def is_inf(b): return b >> 23 & 0xFF == 0xFF and not b & 0x7FFFFF
        if is_nan(sbits):
            bits = sbits | 0x400000
        elif is_nan(mbits):
            bits = mbits | 0x400000
        elif is_inf(mbits):
            if mbits & 0x80000000:
                bits = 0xFFC00000 if is_inf(sbits) else sbits & 0x80000000
            elif not sbits & 0x7FFFFFFF:
                bits = 0xFFC00000
            elif is_inf(sbits):
                bits = sbits
            else:
                bits = (sbits & 0x80000000) | 0x7F800000
        elif is_inf(sbits) or not sbits & 0x7FFFFFFF:
            bits = sbits
        else:
            scale = struct.unpack("<f", struct.pack("<I", mbits))[0]
            n = int(scale)
            if scale < 0 and scale != n:
                n -= 1
            n = max(-400, min(400, n))
            value = struct.unpack("<f", struct.pack("<I", sbits))[0] * 2.0 ** n
            try:
                bits = struct.unpack("<I", struct.pack("<f", value))[0]
            except OverflowError:
                bits = (sbits & 0x80000000) | 0x7F800000
    elif zero:
        bits = 0
    else:
        bits = dbits
    return SUPPER | bits

class MaskedMemDestAbove15Vscalefss(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x55, 0x0A, 0x2D, 0x48, 0x10], "vscalefss", 17, ("m", 0, None, 1, 64, False), 16, 2 | 5 << 8, 7),
                    ([0x62, 0x22, 0x2D, 0x83, 0x2D, 0x4C, 0x81, 0x10], "vscalefss", 25, ("m", 1, 8, 4, 64, False), 16, 3 | 8 | 26 << 8, 8),
                    ([0x62, 0x62, 0x0D, 0x87, 0x2D, 0x38], "vscalefss", 31, ("m", 0, None, 1, 0, False), 16, 7 | 8 | 30 << 8, 6),
                    ([0x62, 0xE2, 0x55, 0x0A, 0x2D, 0x48, 0x20], "vscalefss", 17, ("m", 0, None, 1, 128, False), 16, 2 | 5 << 8, 7),
                    ([0x62, 0x62, 0x0D, 0x07, 0x2D, 0x38], "vscalefss", 31, ("m", 0, None, 1, 0, False), 16, 7 | 30 << 8, 6),
                    ([0x62, 0xE2, 0x55, 0x8A, 0x2D, 0x48, 0x10], "vscalefss", 17, ("m", 0, None, 1, 64, False), 16, 2 | 8 | 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x55, 0x0A, 0x2D, 0x48, 0x10]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE0), (1, 0xE3),
                                 (2, 0xD5), (2, 0x54), (2, 0x56), (2, 0x57),
                                 (2, 0x51), (3, 0x08), (3, 0x1A), (3, 0x2A),
                                 (3, 0x4A), (3, 0x6A), (4, 0x2C), (4, 0x2E),
                                 (4, 0xAD), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0xF2] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for sbits, mbits in [(0x3F800000, 0xBF000000), (0x3F800000, 0xBFC00000),
                                     (0x3F800000, 0x3FC00000), (0x3FC00000, 0x40000000),
                                     (0xBFC00000, 0xC0000000), (0x00000001, 0x3F800000),
                                     (0x007FFFFF, 0xBF800000), (0x00800000, 0xBF800000),
                                     (0x7F7FFFFF, 0x3F800000), (0x7F7FFFFF, 0x00000000),
                                     (0x3F800000, 0x42C80000), (0x3F800000, 0xC2C80000),
                                     (0x00000000, 0x7F800000), (0x80000000, 0x7F800000),
                                     (0x3F800000, 0x7F800000), (0xBF800000, 0x7F800000),
                                     (0x7F800000, 0xFF800000), (0x7F800000, 0x3F800000),
                                     (0xFF800000, 0xC0000000), (0x3F800000, 0xFF800000),
                                     (0x00000000, 0xFF800000), (0x7FC00001, 0x3F800000),
                                     (0x7F800001, 0x3F800000), (0xFFC12345, 0x3F800000),
                                     (0x3F800000, 0x7FC00001), (0x3F800000, 0x7F800001),
                                     (0x00000000, 0x7FC00001), (0x7FC00001, 0x7FC54321),
                                     (0x7F800001, 0x7FC54321), (0x7FC00001, 0x7F800001),
                                     (0x3F800000, 0x4E800000), (0x3F800000, 0xCE800000),
                                     (0x00000000, 0x4E800000), (0x7F800000, 0xCE800000),
                                     (0x3F800000, 0x80000000), (0x80000000, 0x00000000),
                                     (0x00800001, 0xBF800000), (0x00800003, 0xBF800000),
                                     (0x00FFFFFD, 0xBF800000), (0x7F000000, 0x3F800000),
                                     (0x7EFFFFFF, 0x3F800000)]:
                    for mask, z in [(1, 0), (0xFFFF, 1), (0, 0), (0xFFFE, 0), (0, 1)]:
                        m = machine(mod, zmm={17: DUPPER | (0xD0000001 << 32) | 0x40204000 | (0xFF << 200),
                                              5: SUPPER | sbits},
                                    k={2: mask}, mem={64: (4, mbits)})
                        m.step(dec(mod, [0x62, 0xE2, 0x55, 0x0A | (z << 7), 0x2D, 0x48, 0x10]))
                        want = model(0x40204000, sbits, mbits, mask & 1, bool(z))
                        self.assertEqual(m.zmm[17], want)
                        self.assertEqual(m.xmm[17], want)
                m = machine(mod, zmm={31: DUPPER | 0x40204000, 30: SUPPER | 0x3FC00000},
                            k={7: 1}, mem={0: (4, 0x40000000)})
                m.step(dec(mod, [0x62, 0x62, 0x0D, 0x87, 0x2D, 0x38]))
                self.assertEqual(m.zmm[31], model(0x40204000, 0x3FC00000, 0x40000000, 1, True))
if __name__ == "__main__":
    unittest.main()
