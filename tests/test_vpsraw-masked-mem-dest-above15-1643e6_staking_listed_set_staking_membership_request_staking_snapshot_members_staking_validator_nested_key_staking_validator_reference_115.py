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

VALS = [[0x8000, 0xFFFF, 0x1234, 0x0001, 0x7FFF, 0xAAAA, 0x5555, 0x8001],
        [0, 1, 2, 0x4000, 0x00FF, 0xFF00, 0x1357, 0xFEDC]]
OLD_LANES = [0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666, 0x7777, 0x8888]
OLD = sum(v << (16 * i) for i, v in enumerate(OLD_LANES)) | (0xFF << 300)

def pack(vals):
    return sum(v << (16 * i) for i, v in enumerate(vals))

def expected(vals, mask, zero, count):
    out = 0
    for lane in range(8):
        if mask >> lane & 1:
            v = vals[lane]; bits = (0xFFFF if v & 0x8000 else 0) if count > 15 else ((v - 0x10000 if v & 0x8000 else v) >> count) & 0xFFFF
        elif zero:
            bits = 0
        else:
            bits = OLD_LANES[lane]
        out |= bits << (16 * lane)
    return out

class MaskedMemDestAbove15Vpsraw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF1, 0x75, 0x02, 0x71, 0x60, 0x02, 0x03], "vpsraw", 17, ("m", 0, None, 1, 32, False), 16, 2 | 3 << 4, 8),
                    ([0x62, 0xB1, 0x35, 0x83, 0x71, 0x64, 0x81, 0x04, 0x0F], "vpsraw", 25, ("m", 1, 8, 4, 64, False), 16, 3 | 8 | 15 << 4, 9),
                    ([0x62, 0xF1, 0x05, 0x87, 0x71, 0x20, 0x10], "vpsraw", 31, ("m", 0, None, 1, 0, False), 16, 7 | 8 | 16 << 4, 7),
                    ([0x62, 0xF1, 0x7D, 0x01, 0x71, 0x23, 0x00], "vpsraw", 16, ("m", 3, None, 1, 0, False), 16, 1, 7),
                    ([0x62, 0xF1, 0x75, 0x82, 0x71, 0x60, 0x02, 0xFF], "vpsraw", 17, ("m", 0, None, 1, 32, False), 16, 2 | 8 | 255 << 4, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xF1, 0x75, 0x02, 0x71, 0x60, 0x02, 0x03]
                bad = []
                for idx, val in [(1, 0x71), (1, 0xE1), (1, 0xF0), (1, 0xF2), (1, 0xF5),
                                 (2, 0xF5), (2, 0x74), (2, 0x76), (2, 0x77), (2, 0x71),
                                 (3, 0x1A), (3, 0x22), (3, 0x42), (3, 0x62), (3, 0x12), (3, 0x0A), (3, 0x00),
                                 (4, 0x72), (4, 0x70),
                                 (5, 0xD0), (5, 0x50), (5, 0x40), (5, 0x58)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for vals in VALS:
                    for count in [0, 1, 3, 7, 8, 15, 16, 255]:
                        for mask in [0, 1, 0xA5, 0x5A, 0xFF, 0x1FF, 0xF0]:
                            for zero in [False, True]:
                                p2 = 0x87 if zero else 0x07
                                m = machine(mod, zmm={31: OLD}, k={7: mask},
                                            mem={0: (16, pack(vals))})
                                m.step(dec(mod, [0x62, 0xF1, 0x05, p2, 0x71, 0x20, count]))
                                self.assertEqual(m.zmm[31], expected(vals, mask, zero, count))
                                self.assertEqual(m.xmm[31], expected(vals, mask, zero, count))
                m = machine(mod, zmm={17: OLD}, k={2: 0xA5},
                            mem={32: (16, pack(VALS[0]))})
                m.step(dec(mod, [0x62, 0xF1, 0x75, 0x82, 0x71, 0x60, 0x02, 0x03]))
                self.assertEqual(m.zmm[17], expected(VALS[0], 0xA5, True, 3))
if __name__ == "__main__":
    unittest.main()
