import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
MODULES = [staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115]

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

VALS = [[0, 1, -1, 16777217], [2147483647, -2147483648, 16777216, -16777217],
        [123456789, -987654321, 8388607, 8388609], [-16777215, 33554433, -33554433, 1073741824],
        [5, -5, 1000000, -1000000], [2147483646, -2147483646, 16777218, -16777218]]
OLD_LANES = [0x3F800000, 0x40000000, 0xDEADBEEF, 0x7FC00001]
OLD = sum(v << (32 * i) for i, v in enumerate(OLD_LANES)) | (0xFF << 300)

def pack(vals):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))

def expected(vals, mask, zero):
    out = 0
    for lane in range(4):
        if mask >> lane & 1:
            bits = struct.unpack("<I", struct.pack("<f", float(vals[lane])))[0]
        elif zero:
            bits = 0
        else:
            bits = OLD_LANES[lane]
        out |= bits << (32 * lane)
    return out

class MaskedMemDestAbove15Vcvtdq2ps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x7C, 0x0A, 0x5B, 0x48, 0x02], "vcvtdq2ps", 17, ("m", 0, None, 1, 32, False), 16, 2, 7),
                    ([0x62, 0x21, 0x7C, 0x8B, 0x5B, 0x4C, 0x81, 0x04], "vcvtdq2ps", 25, ("m", 1, 8, 4, 64, False), 16, 3 | 8, 8),
                    ([0x62, 0x61, 0x7C, 0x8F, 0x5B, 0x38], "vcvtdq2ps", 31, ("m", 0, None, 1, 0, False), 16, 7 | 8, 6),
                    ([0x62, 0xE1, 0x7C, 0x09, 0x5B, 0x03], "vcvtdq2ps", 16, ("m", 3, None, 1, 0, False), 16, 1, 6),
                    ([0x62, 0xE1, 0x7C, 0x8A, 0x5B, 0x48, 0x02], "vcvtdq2ps", 17, ("m", 0, None, 1, 32, False), 16, 2 | 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x7C, 0x0A, 0x5B, 0x48, 0x02]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE3), (1, 0xE5),
                                 (2, 0xFC), (2, 0x7D), (2, 0x7E), (2, 0x7F), (2, 0x78), (2, 0x6C),
                                 (3, 0x1A), (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x08), (3, 0x80), (3, 0x02),
                                 (4, 0x5A), (4, 0x5C),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for vals in VALS:
                    for mask in [0, 1, 2, 5, 10, 15, 0xFE, 0xFF, 0xF0]:
                        for zero in [False, True]:
                            p2 = 0x8F if zero else 0x0F
                            m = machine(mod, zmm={31: OLD}, k={7: mask},
                                        mem={0: (16, pack(vals))})
                            m.step(dec(mod, [0x62, 0x61, 0x7C, p2, 0x5B, 0x38]))
                            self.assertEqual(m.zmm[31], expected(vals, mask, zero))
                            self.assertEqual(m.xmm[31], expected(vals, mask, zero))
                m = machine(mod, zmm={17: OLD}, k={2: 0xA},
                            mem={32: (16, pack(VALS[1]))})
                m.step(dec(mod, [0x62, 0xE1, 0x7C, 0x8A, 0x5B, 0x48, 0x02]))
                self.assertEqual(m.zmm[17], expected(VALS[1], 0xA, True))
if __name__ == "__main__":
    unittest.main()
