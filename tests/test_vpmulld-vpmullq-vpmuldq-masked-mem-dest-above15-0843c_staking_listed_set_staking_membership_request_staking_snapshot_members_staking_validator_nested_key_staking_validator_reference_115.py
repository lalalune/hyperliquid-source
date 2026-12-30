import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
MODULES = [staking_listed_set115, staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115]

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

SD = [0x80000000, 0x7FFFFFFF, 0xFFFFFFFF, 0, 1, 0xFFFFFFFE, 0x40000000, 0xC0000000, 0x12345678, 0x9ABCDEF0, 0x00010000, 0xFFFF0000, 3, 0xFFFFFFFD, 0x7FFFFFFE, 0x80000001]
MD = [0x7FFFFFFF, 0x80000000, 1, 0xFFFFFFFF, 0xFFFFFFFE, 1, 0xC0000000, 0x40000000, 0x9ABCDEF0, 0x12345678, 0xFFFF0000, 0x00010000, 0xFFFFFFFD, 3, 0x80000001, 0x7FFFFFFE]
OD = [0xA5000000 + i for i in range(16)]
SQ = [SD[2 * i] | SD[2 * i + 1] << 32 for i in range(8)]
MQ = [MD[2 * i] | MD[2 * i + 1] << 32 for i in range(8)]
OQ = [OD[2 * i] | OD[2 * i + 1] << 32 for i in range(8)]
def packd(w): return sum(x << (32 * i) for i, x in enumerate(w))

def model(kind, mask, width, zero):
    sg = lambda x: x - 0x100000000 if x & 0x80000000 else x
    out = 0
    if kind == 0:
        for i in range(width // 4):
            v = (SD[i] * MD[i] & 0xFFFFFFFF) if mask >> i & 1 else (0 if zero else OD[i])
            out |= v << (32 * i)
    else:
        for i in range(width // 8):
            if mask >> i & 1:
                v = (SQ[i] * MQ[i] & 0xFFFFFFFFFFFFFFFF) if kind == 1 else (sg(SD[2 * i]) * sg(MD[2 * i]) & 0xFFFFFFFFFFFFFFFF)
            else:
                v = 0 if zero else OQ[i]
            out |= v << (64 * i)
    return out

class MaskedMemDestAbove15VpmulldVpmullqVpmuldq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x6D, 0x02, 0x40, 0x48, 0x04], "vpmulld", 17, ("m", 0, None, 1, 64, False), 16, 2 | 18 << 8, 7),
                    ([0x62, 0x22, 0xAD, 0xA3, 0x40, 0x4C, 0x81, 0x02], "vpmullq", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 64 | 26 << 8, 8),
                    ([0x62, 0x62, 0x8D, 0xC7, 0x28, 0x38], "vpmuldq", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 128 | 30 << 8, 6),
                    ([0x62, 0xE2, 0xFD, 0x09, 0x40, 0x00], "vpmullq", 16, ("m", 0, None, 1, 0, False), 16, 1 | 64, 6),
                    ([0x62, 0xE2, 0x55, 0x2A, 0x40, 0x48, 0x01], "vpmulld", 17, ("m", 0, None, 1, 32, False), 32, 2 | 16 | 5 << 8, 7),
                    ([0x62, 0xE2, 0x55, 0x4A, 0x40, 0x48, 0x01], "vpmulld", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x6D, 0x02, 0x40, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (1, 0xE0),
                                 (2, 0x6C), (2, 0x6E), (2, 0x6F), (2, 0x69),
                                 (3, 0x12), (3, 0x00), (3, 0x62),
                                 (4, 0x41), (4, 0x28), (4, 0x3E), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpmulld xmm17{k2=0xA}, xmm18, [rax+64] merging
                m = machine(mod, zmm={17: packd(OD[:4]) | (0xFF << 200), 18: packd(SD[:4])},
                            k={2: 0xA}, mem={64: (16, packd(MD[:4]))})
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0x02, 0x40, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(0, 0xA, 16, False))
                self.assertEqual(m.xmm[17], model(0, 0xA, 16, False))
                # vpmullq ymm25{k3=0x5}{z}, ymm26, SIB mem zeroing
                m = machine(mod, zmm={25: packd(OD[:8]), 26: packd(SD[:8])},
                            k={3: 0x5}, regs={1: 0, 8: 0}, mem={64: (32, packd(MD[:8]))})
                m.step(dec(mod, [0x62, 0x22, 0xAD, 0xA3, 0x40, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], model(1, 0x5, 32, True))
                # vpmuldq zmm31{k7=0xA5}{z}, zmm30, [rax] zeroing
                m = machine(mod, zmm={31: packd(OD), 30: packd(SD)},
                            k={7: 0xA5}, mem={0: (64, packd(MD))})
                m.step(dec(mod, [0x62, 0x62, 0x8D, 0xC7, 0x28, 0x38]))
                self.assertEqual(m.zmm[31], model(2, 0xA5, 64, True))
                # vpmullq xmm16{k1=0x2}, xmm0, [rax] merging
                m = machine(mod, zmm={16: packd(OD[:4]), 0: packd(SD[:4])},
                            k={1: 0x2}, mem={0: (16, packd(MD[:4]))})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x09, 0x40, 0x00]))
                self.assertEqual(m.zmm[16], model(1, 0x2, 16, False))
                # vpmulld ymm17{k2=0x3C}, ymm5, [rax+32] merging
                m = machine(mod, zmm={17: packd(OD[:8]), 5: packd(SD[:8])},
                            k={2: 0x3C}, mem={32: (32, packd(MD[:8]))})
                m.step(dec(mod, [0x62, 0xE2, 0x55, 0x2A, 0x40, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(0, 0x3C, 32, False))
                # vpmulld zmm17{k2=0x8005}, zmm5, [rax+64] merging
                m = machine(mod, zmm={17: packd(OD), 5: packd(SD)},
                            k={2: 0x8005}, mem={64: (64, packd(MD))})
                m.step(dec(mod, [0x62, 0xE2, 0x55, 0x4A, 0x40, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(0, 0x8005, 64, False))
                # vpmuldq ymm20{k5}, ymm21, rip-rel decode check
                row = dec(mod, [0x62, 0xE2, 0xD5, 0x25, 0x28, 0x25, 0x10, 0, 0, 0])
                self.assertEqual((row.op, row.a, row.width, row.cc), ("vpmuldq", ("x", 20), 32, 5 | 16 | 128 | 21 << 8))
if __name__ == "__main__":
    unittest.main()
