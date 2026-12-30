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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

def model(src1, src2, old, mask, z, imm):
    out = []
    for i in range(2):
        if mask >> i & 1: out.append(((src2[i] << 64 | src1[i]) >> (imm & 63)) & 0xFFFFFFFFFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[i] & 0xFFFFFFFFFFFFFFFF)
    return pack(out)

class MaskedRegDestAbove15VpshrdqImm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0xDD, 0x0A, 0x73, 0xCD, 0x05], 17, ("x", 5), 4 | 2 << 5 | 5 << 9, 7),
                    ([0x62, 0x23, 0xE5, 0x87, 0x73, 0xFC, 0x3F], 31, ("x", 20), 19 | 7 << 5 | 1 << 8 | 63 << 9, 7),
                    ([0x62, 0xE3, 0xFD, 0x09, 0x73, 0xC1, 0x01], 16, ("x", 1), 0 | 1 << 5 | 1 << 9, 7),
                    ([0x62, 0x03, 0x85, 0x03, 0x73, 0xC6, 0x11], 24, ("x", 30), 31 | 3 << 5 | 17 << 9, 7),
                    ([0x62, 0x43, 0xBD, 0x8D, 0x73, 0xC9, 0x40], 25, ("x", 9), 8 | 5 << 5 | 1 << 8 | 64 << 9, 7),
                    ([0x62, 0xA3, 0xFD, 0x06, 0x73, 0xE1, 0x00], 20, ("x", 17), 16 | 6 << 5, 7),
                    ([0x62, 0xE3, 0xDD, 0x0A, 0x73, 0xCD, 0xFF], 17, ("x", 5), 4 | 2 << 5 | 255 << 9, 7),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpshrdq", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE3, 0xDD, 0x0A, 0x73, 0xCD, 0x05]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xEA),
                                 (2, 0x5D), (2, 0xD9), (2, 0xDC), (2, 0xDE), (2, 0xDF),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08),
                                 (4, 0x72), (4, 0x74), (4, 0xFF),
                                 (5, 0x4D), (5, 0x0D), (5, 0x8D)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                src1 = [0x0123456789ABCDEF, 0x8000000000000001]
                src2 = [0xFEDCBA9876543210, 0x1111111111111111]
                old = [0xA000000000000001, 0xA000000000000002]
                for mask in range(4):
                    m = machine(mod, k={2: mask}, xmm={17: pack(old), 4: pack(src1), 5: pack(src2)})
                    m.step(dec(mod, [0x62, 0xE3, 0xDD, 0x0A, 0x73, 0xCD, 0x05]))
                    self.assertEqual(m.xmm[17], model(src1, src2, old, mask, 0, 5), mask)
                    m = machine(mod, k={2: mask}, xmm={17: pack(old), 4: pack(src1), 5: pack(src2)})
                    m.step(dec(mod, [0x62, 0xE3, 0xDD, 0x8A, 0x73, 0xCD, 0x05]))
                    self.assertEqual(m.xmm[17], model(src1, src2, old, mask, 1, 5), mask)
                for imm in (0, 1, 63, 64, 255):
                    m = machine(mod, k={2: 3}, xmm={17: pack(old), 4: pack(src1), 5: pack(src2)})
                    m.step(dec(mod, [0x62, 0xE3, 0xDD, 0x0A, 0x73, 0xCD, imm]))
                    self.assertEqual(m.xmm[17], model(src1, src2, old, 3, 0, imm), imm)
                m = machine(mod, k={2: 2}, xmm={17: pack(src1), 5: pack(src2)})
                m.step(dec(mod, [0x62, 0xE3, 0xF5, 0x02, 0x73, 0xCD, 0x05]))
                self.assertEqual(m.xmm[17], model(src1, src2, src1, 2, 0, 5))
                m = machine(mod, k={2: 1}, xmm={17: pack(src2), 4: pack(src1)})
                m.step(dec(mod, [0x62, 0xA3, 0xDD, 0x0A, 0x73, 0xC9, 0x05]))
                self.assertEqual(m.xmm[17], model(src1, src2, src2, 1, 0, 5))
                m = machine(mod, k={5: 1}, xmm={25: pack(old), 8: pack(src1), 9: pack(src2)})
                m.step(dec(mod, [0x62, 0x43, 0xBD, 0x8D, 0x73, 0xC9, 0x40]))
                self.assertEqual(m.xmm[25], model(src1, src2, old, 1, 1, 64))
if __name__ == "__main__": unittest.main()
