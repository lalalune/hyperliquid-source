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

def machine(mod, k=None, xmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (xmm or {}).items(): m.xmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

SRC1 = [0x11111111, 0x22222222, 0x33333333, 0x44444444]
SRC2 = [0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD]
OLD = [0x01020304, 0x05060708, 0x090A0B0C, 0x0D0E0F10]

def model(src1, src2, old, mask, z, imm):
    concat = src2 + src1
    count = imm & 3
    out = []
    for i in range(4):
        if mask >> i & 1: out.append(concat[i + count])
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)

class MaskedRegDestAbove15Valignd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0x65, 0x0A, 0x03, 0xCC, 0x01], 17, ("x", 4), 3 | 2 << 5 | 0x01 << 9, 7),
                    ([0x62, 0x23, 0x65, 0x87, 0x03, 0xFC, 0x03], 31, ("x", 20), 19 | 7 << 5 | 1 << 8 | 0x03 << 9, 7),
                    ([0x62, 0xE3, 0x7D, 0x09, 0x03, 0xC0, 0x00], 16, ("x", 0), 0 | 1 << 5, 7),
                    ([0x62, 0xE3, 0x65, 0x8A, 0x03, 0xCC, 0x21], 17, ("x", 4), 3 | 2 << 5 | 1 << 8 | 0x21 << 9, 7),
                    ([0x62, 0x83, 0x1D, 0x02, 0x03, 0xCF, 0x85], 17, ("x", 31), 28 | 2 << 5 | 0x85 << 9, 7),
                    ([0x62, 0x23, 0x05, 0x0B, 0x03, 0xC0, 0x02], 24, ("x", 16), 15 | 3 << 5 | 0x02 << 9, 7),
                    ([0x62, 0x43, 0x3D, 0x8D, 0x03, 0xC9, 0xFF], 25, ("x", 9), 8 | 5 << 5 | 1 << 8 | 0xFF << 9, 7),
                    ([0x62, 0xA3, 0x05, 0x06, 0x03, 0xE1, 0x04], 20, ("x", 17), 31 | 6 << 5 | 0x04 << 9, 7),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("valignd", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE3, 0x65, 0x0A, 0x03, 0xCC, 0x01]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xEB),
                                 (2, 0xE5), (2, 0x64), (2, 0x66), (2, 0x67), (2, 0x60),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08),
                                 (4, 0x02), (4, 0x04), (4, 0xFF),
                                 (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in range(16):
                    for imm in [0, 1, 2, 3, 4, 5, 0x85, 0xFF, 0xFC]:
                        m = machine(mod, k={2: mask}, xmm={17: pack(OLD), 3: pack(SRC1), 4: pack(SRC2)})
                        m.step(dec(mod, [0x62, 0xE3, 0x65, 0x0A, 0x03, 0xCC, imm]))
                        self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0, imm), (mask, imm))
                        m = machine(mod, k={2: mask}, xmm={17: pack(OLD), 3: pack(SRC1), 4: pack(SRC2)})
                        m.step(dec(mod, [0x62, 0xE3, 0x65, 0x8A, 0x03, 0xCC, imm]))
                        self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 1, imm), (mask, imm))
                m = machine(mod, k={2: 0xF0}, xmm={17: pack(OLD), 3: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [0x62, 0xE3, 0x65, 0x8A, 0x03, 0xCC, 0x01]))
                self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, 0, 1, 1))
                m = machine(mod, k={2: 0xA}, xmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [0x62, 0xE3, 0x75, 0x02, 0x03, 0xCC, 0x01]))
                self.assertEqual(m.xmm[17], model(SRC1, SRC2, SRC1, 0xA, 0, 1))
                m = machine(mod, k={2: 0x5}, xmm={17: pack(SRC2), 3: pack(SRC1)})
                m.step(dec(mod, [0x62, 0xA3, 0x65, 0x0A, 0x03, 0xC9, 0x01]))
                self.assertEqual(m.xmm[17], model(SRC1, SRC2, SRC2, 0x5, 0, 1))
                m = machine(mod, k={5: 0x9}, xmm={25: pack(OLD), 8: pack(SRC1), 9: pack(SRC2)})
                m.step(dec(mod, [0x62, 0x43, 0x3D, 0x8D, 0x03, 0xC9, 0xFF]))
                self.assertEqual(m.xmm[25], model(SRC1, SRC2, OLD, 0x9, 1, 0xFF))
if __name__ == "__main__": unittest.main()
