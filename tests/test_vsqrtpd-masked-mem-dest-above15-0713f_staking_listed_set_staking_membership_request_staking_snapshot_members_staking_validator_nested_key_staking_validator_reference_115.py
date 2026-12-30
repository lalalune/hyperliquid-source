import math, struct, sys, unittest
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

def d2b(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
def pack(vals): return sum(v << (64 * i) for i, v in enumerate(vals))
MEMF = [4.0, 9.0, -1.0, 0.0, -0.0, 2.0, 16.0, 0.25]
MEM = [d2b(x) for x in MEMF]
MEM[6] = 0x7FF4000000000001
OLD = [d2b(123.0)] * 8

def sqrt_lane(bits):
    value = struct.unpack("<d", struct.pack("<Q", bits))[0]
    if (bits >> 52) & 0x7FF == 0x7FF and bits & ((1 << 52) - 1):
        return bits | (1 << 51)
    if value < 0:
        return 0xFFF8000000000000
    return d2b(math.sqrt(value))

def model(mask, lanes, zero):
    out = []
    for i in range(lanes):
        if (mask >> i) & 1: out.append(sqrt_lane(MEM[i]))
        elif zero: out.append(0)
        else: out.append(OLD[i])
    return pack(out)

class MaskedMemDestAbove15Vsqrtpd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0xFD, 0x0A, 0x51, 0x48, 0x04], 17, ("m", 0, None, 1, 64, False), 16, 2, 7),
                    ([0x62, 0x21, 0xFD, 0xAB, 0x51, 0x4C, 0x81, 0x02], 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16, 8),
                    ([0x62, 0x61, 0xFD, 0xCF, 0x51, 0x38], 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32, 6),
                    ([0x62, 0xE1, 0xFD, 0x09, 0x51, 0x00], 16, ("m", 0, None, 1, 0, False), 16, 1, 6),
                    ([0x62, 0xE1, 0xFD, 0x4D, 0x51, 0x20], 20, ("m", 0, None, 1, 0, False), 64, 5 | 32, 6),
                ]
                for raw, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vsqrtpd", ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0xFD, 0x0A, 0x51, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE3), (1, 0xE0),
                                 (2, 0x7C), (2, 0xFC), (2, 0xFE), (2, 0xFF), (2, 0xF5), (2, 0xF9),
                                 (3, 0x1A), (3, 0x02), (3, 0x08), (3, 0x6A),
                                 (4, 0x5D), (4, 0x5F), (4, 0x52), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, zmm={17: pack(OLD[:2]) | (0xFF << 200)}, k={2: 1}, mem={64: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x0A, 0x51, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(1, 2, False))
                self.assertEqual(m.xmm[17], model(1, 2, False))
                m = machine(mod, zmm={25: pack(OLD[:4])}, k={3: 0x5}, regs={1: 0, 8: 0}, mem={64: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0x21, 0xFD, 0xAB, 0x51, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], model(0x5, 4, True))
                m = machine(mod, zmm={31: pack(OLD)}, k={7: 0xA5}, mem={0: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0x61, 0xFD, 0xCF, 0x51, 0x38]))
                self.assertEqual(m.zmm[31], model(0xA5, 8, True))
                m = machine(mod, zmm={16: pack(OLD[:2])}, k={1: 2}, mem={0: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x09, 0x51, 0x00]))
                self.assertEqual(m.zmm[16], model(2, 2, False))
                # all lanes: negative -> indefinite QNaN, SNaN quieted, -0 kept
                m = machine(mod, zmm={20: pack(OLD)}, k={5: 0xFF}, mem={0: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x4D, 0x51, 0x20]))
                self.assertEqual(m.zmm[20], model(0xFF, 8, False))
                self.assertEqual(m.zmm[20] >> (64 * 2) & 0xFFFFFFFFFFFFFFFF, 0xFFF8000000000000)
                self.assertEqual(m.zmm[20] >> (64 * 6) & 0xFFFFFFFFFFFFFFFF, 0x7FFC000000000001)
                self.assertEqual(m.zmm[20] >> (64 * 4) & 0xFFFFFFFFFFFFFFFF, 0x8000000000000000)
if __name__ == "__main__":
    unittest.main()
