import math, struct, sys, unittest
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

MEMF = [0.0, 1.0, 4.0, 9.0, 16.0, 25.0, 2.0, 3.0, 100.0, 0.25, 49.0, 81.0, 121.0, 6.25, 36.0, 64.0]
MEMD = [0.0, 4.0, 9.0, 16.0, 2.0, 100.0, 0.25, 36.0]
OLDF = [100.0 + i for i in range(16)]
OLDD = [200.0 + i for i in range(8)]
def packf(vals): return sum(int.from_bytes(struct.pack("<f", v), "little") << (32 * i) for i, v in enumerate(vals))
def packd(vals): return sum(int.from_bytes(struct.pack("<d", v), "little") << (64 * i) for i, v in enumerate(vals))

def model(kind, mask, width, zero):
    # Exact sqrt (perfect squares give exact roots); rsqrt14 modelled
    # as float32 1/sqrt(x), inside the 2^-14 hardware tolerance.
    elem = 8 if kind == 1 else 4; ebits = 8 * elem; emask = (1 << ebits) - 1
    fmt = "<d" if kind == 1 else "<f"
    src = MEMD if kind == 1 else MEMF; oldv = OLDD if kind == 1 else OLDF
    out = 0
    for i in range(width // elem):
        sh = ebits * i
        if (mask >> i) & 1:
            x = src[i]
            y = 1.0 / math.sqrt(x) if kind == 2 and x else (math.inf if kind == 2 else math.sqrt(x))
            v = int.from_bytes(struct.pack(fmt, y), "little")
        elif zero: v = 0
        else: v = int.from_bytes(struct.pack(fmt, oldv[i]), "little")
        out |= v << sh
    return out

class MemVsqrtpsVsqrtpdVrsqrt14ps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x7C, 0x0A, 0x51, 0x48, 0x04], "vsqrtps", ("x", 17), ("m", 0, None, 1, 64, False), 16, 2, 7),
                    ([0x62, 0x21, 0xFD, 0xAB, 0x51, 0x4C, 0x81, 0x02], "vsqrtpd", ("x", 25), ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 64, 8),
                    ([0x62, 0x61, 0x7C, 0xCF, 0x51, 0x38], "vsqrtps", ("x", 31), ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32, 6),
                    ([0x62, 0xE1, 0xFD, 0x09, 0x51, 0x00], "vsqrtpd", ("x", 16), ("m", 0, None, 1, 0, False), 16, 1 | 64, 6),
                    ([0x62, 0xE2, 0x7D, 0x0A, 0x4E, 0x48, 0x04], "vrsqrt14ps", ("x", 17), ("m", 0, None, 1, 64, False), 16, 2 | 128, 7),
                    ([0x62, 0x22, 0x7D, 0xAB, 0x4E, 0x4C, 0x81, 0x02], "vrsqrt14ps", ("x", 25), ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 128, 8),
                    ([0x62, 0x62, 0x7D, 0xCF, 0x4E, 0x38], "vrsqrt14ps", ("x", 31), ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 128, 6),
                    ([0x62, 0xE1, 0x7C, 0x2A, 0x51, 0x48, 0x01], "vsqrtps", ("x", 17), ("m", 0, None, 1, 32, False), 32, 2 | 16, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, a, b, width, cc, size))
                base = [0x62, 0xE1, 0x7C, 0x0A, 0x51, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE0), (1, 0xE3), (1, 0xE2),
                                 (2, 0x74), (2, 0x04), (2, 0x78), (2, 0x7D), (2, 0xFC), (2, 0x7E),
                                 (3, 0x1A), (3, 0x02), (3, 0x6A), (3, 0x08),
                                 (4, 0x52), (4, 0x4E), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                # vrsqrt14pd (W=1, opcode 4F) and W/pp mismatches on 4E
                for idx, val in [(2, 0xFD), (2, 0x7C), (4, 0x4F), (1, 0xE1)]:
                    b = [0x62, 0xE2, 0x7D, 0x0A, 0x4E, 0x48, 0x04]; b[idx] = val; bad.append(b)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, zmm={17: packf(OLDF[:4]) | (0xFF << 200)},
                            k={2: 0xA}, mem={64: (16, packf(MEMF[:4]))})
                m.step(dec(mod, [0x62, 0xE1, 0x7C, 0x0A, 0x51, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(0, 0xA, 16, False))
                self.assertEqual(m.xmm[17], model(0, 0xA, 16, False))
                m = machine(mod, zmm={25: packd(OLDD[:4])},
                            k={3: 0x5}, regs={1: 0, 8: 0}, mem={64: (32, packd(MEMD[:4]))})
                m.step(dec(mod, [0x62, 0x21, 0xFD, 0xAB, 0x51, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], model(1, 0x5, 32, True))
                m = machine(mod, zmm={31: packf(OLDF)},
                            k={7: 0xA5A5}, mem={0: (64, packf(MEMF))})
                m.step(dec(mod, [0x62, 0x61, 0x7C, 0xCF, 0x51, 0x38]))
                self.assertEqual(m.zmm[31], model(0, 0xA5A5, 64, True))
                m = machine(mod, zmm={16: packd(OLDD[:2])},
                            k={1: 0x1}, mem={0: (16, packd(MEMD[:2]))})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x09, 0x51, 0x00]))
                self.assertEqual(m.zmm[16], model(1, 0x1, 16, False))
                m = machine(mod, zmm={17: packf(OLDF[:4])},
                            k={2: 0xA}, mem={64: (16, packf(MEMF[:4]))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x0A, 0x4E, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(2, 0xA, 16, False))
                m = machine(mod, zmm={25: packf(OLDF[:8])},
                            k={3: 0xA5}, regs={1: 0, 8: 0}, mem={64: (32, packf(MEMF[:8]))})
                m.step(dec(mod, [0x62, 0x22, 0x7D, 0xAB, 0x4E, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], model(2, 0xA5, 32, True))
                m = machine(mod, zmm={31: packf(OLDF)},
                            k={7: 0xA5A5}, mem={0: (64, packf(MEMF))})
                m.step(dec(mod, [0x62, 0x62, 0x7D, 0xCF, 0x4E, 0x38]))
                self.assertEqual(m.zmm[31], model(2, 0xA5A5, 64, True))
                # exact roots of perfect squares, lane check
                lane = (m.zmm[31] >> 64) & 0xFFFFFFFF
                self.assertEqual(struct.unpack("<f", lane.to_bytes(4, "little"))[0], 0.5)
                m = machine(mod, zmm={17: packf(OLDF[:8])},
                            k={2: 0x5A}, mem={32: (32, packf(MEMF[:8]))})
                m.step(dec(mod, [0x62, 0xE1, 0x7C, 0x2A, 0x51, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(0, 0x5A, 32, False))
                row = dec(mod, [0x62, 0xE1, 0xFD, 0x2D, 0x51, 0x25, 0x10, 0, 0, 0])
                self.assertEqual((row.op, row.a, row.width), ("vsqrtpd", ("x", 20), 32))
if __name__ == "__main__":
    unittest.main()
