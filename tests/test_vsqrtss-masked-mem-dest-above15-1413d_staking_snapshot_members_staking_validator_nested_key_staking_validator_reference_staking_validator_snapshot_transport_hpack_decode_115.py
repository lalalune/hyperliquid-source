import math, struct, sys, unittest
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

def f32bits(x): return struct.unpack("<I", struct.pack("<f", x))[0]
DUPPER = (0xD0000001 << 32) | (0xD0000002 << 64) | (0xD0000003 << 96)
SUPPER = (0x50000001 << 32) | (0x50000002 << 64) | (0x50000003 << 96)
def model(dbits, sbits, mbits, maskbit, zero):
    if maskbit:
        if mbits & 0x7F800000 == 0x7F800000 and mbits & 0x7FFFFF:
            bits = mbits | 0x400000
        elif mbits & 0x80000000 and mbits & 0x7FFFFFFF:
            bits = 0xFFC00000
        elif not mbits & 0x7FFFFFFF:
            bits = mbits
        else:
            v = struct.unpack("<f", struct.pack("<I", mbits))[0]
            bits = struct.unpack("<I", struct.pack("<f", math.sqrt(v)))[0]
    elif zero:
        bits = 0
    else:
        bits = dbits
    return SUPPER | bits

class MaskedMemDestAbove15Vsqrtss(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x56, 0x0A, 0x51, 0x48, 0x08], "vsqrtss", 17, ("m", 0, None, 1, 32, False), 16, 2 | 5 << 8, 7),
                    ([0x62, 0x21, 0x2E, 0x83, 0x51, 0x4C, 0x81, 0x10], "vsqrtss", 25, ("m", 1, 8, 4, 64, False), 16, 3 | 8 | 26 << 8, 8),
                    ([0x62, 0x61, 0x0E, 0x87, 0x51, 0x38], "vsqrtss", 31, ("m", 0, None, 1, 0, False), 16, 7 | 8 | 30 << 8, 6),
                    ([0x62, 0xE1, 0x56, 0x0A, 0x51, 0x48, 0x10], "vsqrtss", 17, ("m", 0, None, 1, 64, False), 16, 2 | 5 << 8, 7),
                    ([0x62, 0x61, 0x0E, 0x07, 0x51, 0x38], "vsqrtss", 31, ("m", 0, None, 1, 0, False), 16, 7 | 30 << 8, 6),
                    ([0x62, 0xE1, 0x56, 0x8A, 0x51, 0x48, 0x08], "vsqrtss", 17, ("m", 0, None, 1, 32, False), 16, 2 | 8 | 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x56, 0x0A, 0x51, 0x48, 0x08]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE3),
                                 (2, 0xD6), (2, 0x52), (2, 0x55), (2, 0x57),
                                 (2, 0x54), (3, 0x1A), (3, 0x08), (3, 0x2A),
                                 (3, 0x4A), (3, 0x6A), (4, 0x58), (4, 0x59),
                                 (4, 0x99), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0xF3] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for sbits, mbits in [(0x3FC00000, 0x40800000), (0x3FC00000, 0x40100000),
                                     (0x3FC00000, 0x40000000), (0x3FC00000, 0x80000000),
                                     (0x3FC00000, 0x00000000), (0x3FC00000, 0xC0000000),
                                     (0x3FC00000, 0xFF800000), (0x3FC00000, 0x7F800000),
                                     (0x3FC00000, 0x7FA00000), (0x3FC00000, 0x7F800001),
                                     (0x3FC00000, 0xFF800001), (0x3FC00000, 0x00000001),
                                     (0x3FC00000, 0x7F7FFFFF)]:
                    for mask, z in [(1, 0), (0xFFFF, 1), (0, 0), (0xFFFE, 0), (0, 1)]:
                        m = machine(mod, zmm={17: DUPPER | f32bits(2.5) | (0xFF << 200),
                                              5: SUPPER | sbits},
                                    k={2: mask}, mem={32: (4, mbits)})
                        m.step(dec(mod, [0x62, 0xE1, 0x56, 0x0A | (z << 7), 0x51, 0x48, 0x08]))
                        want = model(f32bits(2.5), sbits, mbits, mask & 1, bool(z))
                        self.assertEqual(m.zmm[17], want)
                        self.assertEqual(m.xmm[17], want)
                m = machine(mod, zmm={31: DUPPER | f32bits(2.5), 30: SUPPER | f32bits(-2.0)},
                            k={7: 1}, mem={0: (4, f32bits(4.0))})
                m.step(dec(mod, [0x62, 0x61, 0x0E, 0x87, 0x51, 0x38]))
                self.assertEqual(m.zmm[31], model(f32bits(2.5), 0xC0000000, 0x40800000, 1, True))
if __name__ == "__main__":
    unittest.main()
