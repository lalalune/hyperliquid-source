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

def machine(mod, k=None, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

def bits(x):
    return int.from_bytes(struct.pack("<d", x), "little")

def bitsf(x):
    return int.from_bytes(struct.pack("<f", x), "little")

def packf(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

SRC = [bits(1.5), bits(-2.25), bits(0.0), bits(-0.0)]
SRC2 = [bits(float("inf")), bits(1e300), 0x7FF0000000000001, 0xFFF8123456789ABC]
SRC3 = [bits(-1e300), bits(1e-320), bits(0.1), bits(-0.1)]
OLD = [bitsf(9.0), bitsf(16.0), bitsf(25.0), bitsf(36.0)]
def conv(raw):
    x = struct.unpack("<d", raw.to_bytes(8, "little"))[0]
    if x != x:
        return (raw >> 32 & 0x80000000) | 0x7FC00000 | ((raw >> 29) & 0x3FFFFF)
    try:
        return bitsf(x)
    except OverflowError:
        return (raw >> 32 & 0x80000000) | 0x7F800000
def model(src, old, mask, z):
    out = []
    for i in range(4):
        if mask >> i & 1: out.append(conv(src[i]))
        elif z: out.append(0)
        else: out.append(old[i])
    return packf(out)

class MaskedReg256DestAbove15Vcvtpd2ps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0xFD, 0x2A, 0x5A, 0xCC], 17, ("x", 4), 2, 6), ([0x62, 0x21, 0xFD, 0xAF, 0x5A, 0xFC], 31, ("x", 20), 7 | 1 << 3, 6), ([0x62, 0xE1, 0xFD, 0x29, 0x5A, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0xE1, 0xFD, 0xAA, 0x5A, 0xCC], 17, ("x", 4), 2 | 1 << 3, 6), ([0x62, 0x81, 0xFD, 0x2A, 0x5A, 0xCF], 17, ("x", 31), 2, 6), ([0x62, 0x21, 0xFD, 0x2B, 0x5A, 0xC0], 24, ("x", 16), 3, 6), ([0x62, 0x41, 0xFD, 0xAD, 0x5A, 0xC9], 25, ("x", 9), 5 | 1 << 3, 6), ([0x62, 0xA1, 0xFD, 0x2E, 0x5A, 0xE1], 20, ("x", 17), 6, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vcvtpd2ps", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE1, 0xFD, 0x2A, 0x5A, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE3), (1, 0xE0), (1, 0xE5), (1, 0xE9), (2, 0x7D), (2, 0xF5), (2, 0xFC), (2, 0xFE), (2, 0xFF), (2, 0xF9), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x22), (3, 0x28), (4, 0x51), (4, 0x5B), (4, 0x59), (4, 0x00), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for src in (SRC, SRC2, SRC3):
                    for mask in range(16):
                        m = machine(mod, k={2: mask}, ymm={17: packf(OLD) | (0xFF << 256), 4: packq(src)})
                        m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x2A, 0x5A, 0xCC]))
                        self.assertEqual(m.zmm[17], model(src, OLD, mask, 0), hex(mask))
                        self.assertEqual(m.xmm[17], model(src, OLD, mask, 0), hex(mask))
                        m = machine(mod, k={2: mask}, ymm={17: packf(OLD) | (0xFF << 256), 4: packq(src)})
                        m.step(dec(mod, [0x62, 0xE1, 0xFD, 0xAA, 0x5A, 0xCC]))
                        self.assertEqual(m.zmm[17], model(src, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xF}, ymm={17: packf(OLD), 4: packq(SRC)})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x2A, 0x5A, 0xCC]))
                self.assertEqual(m.xmm[17] & 0xFFFFFFFF, bitsf(1.5))
                self.assertEqual((m.xmm[17] >> 32) & 0xFFFFFFFF, bitsf(-2.25))
                self.assertEqual((m.xmm[17] >> 64) & 0xFFFFFFFF, 0)
                self.assertEqual((m.xmm[17] >> 96) & 0xFFFFFFFF, 0x80000000)
                self.assertEqual(m.zmm[17] >> 128, 0)
                m = machine(mod, k={2: 0xF}, ymm={17: packf(OLD), 4: packq(SRC2)})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x2A, 0x5A, 0xCC]))
                self.assertEqual(m.xmm[17] & 0xFFFFFFFF, 0x7F800000)
                self.assertEqual((m.xmm[17] >> 32) & 0xFFFFFFFF, 0x7F800000)
                self.assertEqual((m.xmm[17] >> 64) & 0xFFFFFFFF, 0x7FC00000)
                self.assertEqual((m.xmm[17] >> 96) & 0xFFFFFFFF, conv(0xFFF8123456789ABC))
                # destination aliasing src: src ymm read before xmm write
                m = machine(mod, k={2: 0b1010}, ymm={17: packq(SRC)})
                m.step(dec(mod, [0x62, 0xA1, 0xFD, 0x2A, 0x5A, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC, [bits(1.5) & 0xFFFFFFFF, bits(1.5) >> 32, bits(-2.25) & 0xFFFFFFFF, bits(-2.25) >> 32], 0b1010, 0))
                m = machine(mod, k={5: 0b1001}, ymm={25: packf(OLD), 9: packq(SRC2)})
                m.step(dec(mod, [0x62, 0x41, 0xFD, 0xAD, 0x5A, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC2, OLD, 0b1001, 1))
if __name__ == "__main__": unittest.main()
