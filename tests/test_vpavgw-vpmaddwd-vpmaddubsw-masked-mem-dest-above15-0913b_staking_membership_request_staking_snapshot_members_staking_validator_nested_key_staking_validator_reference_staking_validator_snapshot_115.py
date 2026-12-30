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

SRCB = [200, 0, 255, 1, 128, 254, 10, 90] * 8
MEMB = [100, 0, 1, 255, 128, 2, 245, 91] * 8
SRCW = [60000, 0, 65535, 1, 32768, 65534, 1000, 40000] * 4
MEMW = [10000, 0, 1, 65535, 32768, 2, 64536, 25536] * 4
OLDW = [0xA5A5, 0x5A5A, 0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666] * 4

def packb(vals): return sum(v << (8 * i) for i, v in enumerate(vals))
def packw(vals): return sum(v << (16 * i) for i, v in enumerate(vals))
def packd(vals): return sum(v << (32 * i) for i, v in enumerate(vals))
def sgn(v, bits): return v - (1 << bits) if v >> (bits - 1) else v

def model(kind, mask, lanes, zero):
    out = []
    for i in range(lanes):
        if (mask >> i) & 1:
            if kind == 0:
                out.append((SRCW[i] + MEMW[i] + 1) >> 1)
            elif kind == 1:
                out.append(sum(sgn(SRCW[2*i+j], 16) * sgn(MEMW[2*i+j], 16) for j in (0, 1)) & 0xFFFFFFFF)
            else:
                v = sum(SRCB[2*i+j] * sgn(MEMB[2*i+j], 8) for j in (0, 1))
                out.append(max(-32768, min(32767, v)) & 0xFFFF)
        elif zero:
            out.append(0)
        elif kind == 1:
            out.append(OLDW[2*i] | OLDW[2*i+1] << 16)
        else:
            out.append(OLDW[i])
    return packd(out) if kind == 1 else packw(out)

class MaskedMemDestAbove15VpavgwVpmaddwdVpmaddubsw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x6D, 0x02, 0xE3, 0x48, 0x04], "vpavgw", 17, ("m", 0, None, 1, 64, False), 16, 2 | 18 << 8, 7),
                    ([0x62, 0x21, 0x2D, 0xA3, 0xF5, 0x4C, 0x81, 0x02], "vpmaddwd", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 64 | 26 << 8, 8),
                    ([0x62, 0x62, 0x0D, 0xC7, 0x04, 0x38], "vpmaddubsw", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 128 | 30 << 8, 6),
                    ([0x62, 0xE1, 0x7D, 0x09, 0xE3, 0x00], "vpavgw", 16, ("m", 0, None, 1, 0, False), 16, 1, 6),
                    ([0x62, 0xE1, 0x55, 0x2A, 0xF5, 0x48, 0x01], "vpmaddwd", 17, ("m", 0, None, 1, 32, False), 32, 2 | 16 | 64 | 5 << 8, 7),
                    ([0x62, 0xE2, 0x55, 0x4A, 0x04, 0x48, 0x01], "vpmaddubsw", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 128 | 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x6D, 0x02, 0xE3, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE3),
                                 (2, 0xED), (2, 0x6C), (2, 0x6E), (2, 0x6F), (2, 0x69),
                                 (3, 0x12), (3, 0x00), (3, 0x62),
                                 (4, 0xE0), (4, 0xDC), (4, 0x04), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x62, 0xE2, 0x6D, 0x02, 0xF5, 0x48, 0x04])
                bad.append([0x62, 0xE1, 0x6D, 0x02, 0x04, 0x48, 0x04])
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, zmm={17: packw(OLDW[:8]) | (0xFF << 200), 18: packw(SRCW[:8])},
                            k={2: 0xA5}, mem={64: (16, packw(MEMW[:8]))})
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0x02, 0xE3, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(0, 0xA5, 8, False))
                self.assertEqual(m.xmm[17], model(0, 0xA5, 8, False))
                m = machine(mod, zmm={25: packw(OLDW[:16]), 26: packw(SRCW[:16])},
                            k={3: 0xA5}, regs={1: 0, 8: 0}, mem={64: (32, packw(MEMW[:16]))})
                m.step(dec(mod, [0x62, 0x21, 0x2D, 0xA3, 0xF5, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], model(1, 0xA5, 8, True))
                m = machine(mod, zmm={31: packw(OLDW), 30: packb(SRCB)},
                            k={7: 0xA5A5A5A5}, mem={0: (64, packb(MEMB))})
                m.step(dec(mod, [0x62, 0x62, 0x0D, 0xC7, 0x04, 0x38]))
                self.assertEqual(m.zmm[31], model(2, 0xA5A5A5A5, 32, True))
                m = machine(mod, zmm={16: packw(OLDW[:8]), 0: packw(SRCW[:8])},
                            k={1: 0x5A}, mem={0: (16, packw(MEMW[:8]))})
                m.step(dec(mod, [0x62, 0xE1, 0x7D, 0x09, 0xE3, 0x00]))
                self.assertEqual(m.zmm[16], model(0, 0x5A, 8, False))
                m = machine(mod, zmm={17: packw(OLDW[:16]), 5: packw(SRCW[:16])},
                            k={2: 0x5A}, mem={32: (32, packw(MEMW[:16]))})
                m.step(dec(mod, [0x62, 0xE1, 0x55, 0x2A, 0xF5, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(1, 0x5A, 8, False))
                m = machine(mod, zmm={17: packw(OLDW), 5: packb(SRCB)},
                            k={2: 0xA5A5A5A5}, mem={64: (64, packb(MEMB))})
                m.step(dec(mod, [0x62, 0xE2, 0x55, 0x4A, 0x04, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(2, 0xA5A5A5A5, 32, False))
                row = dec(mod, [0x62, 0xE1, 0x55, 0x45, 0xE3, 0x25, 0x10, 0, 0, 0])
                self.assertEqual((row.op, row.a, row.width), ("vpavgw", ("x", 20), 64))
if __name__ == "__main__":
    unittest.main()
