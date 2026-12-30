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

def machine(mod, k=None, mem=None, regs=None, xmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (xmm or {}).items(): m.xmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def pack(vals):
    out = 0
    for i, v in enumerate(vals):
        out |= (v & 0xFF) << (8 * i)
    return out

def model(a_vals, b_vals, imm, mask):
    pred = imm & 7
    result = 0
    for i, (a, b) in enumerate(zip(a_vals, b_vals)):
        hit = (a == b, a < b, a <= b, False, a != b,
               not a < b, not a <= b, True)[pred]
        if hit:
            result |= 1 << i
    return result & mask & 0xFFFF

class MaskedMemSrcGt15Vpcmpub(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF3, 0x55, 0x02, 0x3E, 0x48, 0x04, 0x01], 1, ("m", 0, None, 1, 64, False), 21 | 2 << 5 | 1 << 8, 8),
                    ([0x62, 0xB3, 0x7D, 0x07, 0x3E, 0x5C, 0x81, 0x04, 0x00], 3, ("m", 1, 8, 4, 64, False), 16 | 7 << 5, 9),
                    ([0x62, 0xF3, 0x05, 0x01, 0x3E, 0x38, 0x07], 7, ("m", 0, None, 1, 0, False), 31 | 1 << 5 | 7 << 8, 7),
                    ([0x62, 0xF3, 0x55, 0x03, 0x3E, 0x15, 0x10, 0, 0, 0, 0x02], 2, ("m", None, None, 1, 27, False), 21 | 3 << 5 | 2 << 8, 11),
                    ([0x62, 0xF3, 0x55, 0x04, 0x3E, 0x58, 0xFF, 0x04], 3, ("m", 0, None, 1, -16, False), 21 | 4 << 5 | 4 << 8, 8),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpcmpub", ("k", a), b, 16, cc, size))
                base = [0x62, 0xF3, 0x55, 0x02, 0x3E, 0x48, 0x04, 0x01]
                bad = []
                for idx, val in [(1, 0x73), (1, 0xE3), (1, 0xFB), (1, 0xF2), (1, 0xF1), (1, 0xF0),
                                 (2, 0xD5), (2, 0x51), (2, 0x54), (2, 0x56), (2, 0x57),
                                 (3, 0x82), (3, 0x42), (3, 0x22), (3, 0x62), (3, 0x12), (3, 0x0A), (3, 0x00),
                                 (4, 0x3F), (4, 0x1E), (4, 0x3D),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                a_vals = [0, 255, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140]
                b_vals = [1, 255, 9, 20, 31, 39, 50, 61, 69, 80, 91, 99, 110, 121, 129, 140]
                for imm in list(range(8)) + [9, 0xFF, 0x40]:
                    for mask in [0, 1, 0x8000, 0xFFFF, 0xAAAA, 0x1FFFF]:
                        m = machine(mod, k={1: 0xFFFF, 2: mask},
                                    xmm={21: pack(a_vals)}, mem={64: (16, pack(b_vals))})
                        m.step(dec(mod, [0x62, 0xF3, 0x55, 0x02, 0x3E, 0x48, 0x04, imm]))
                        self.assertEqual(m.k[1], model(a_vals, b_vals, imm, mask),
                                         (imm, mask))
                # unsigned extremes / equal bytes, dest aliasing writemask
                a2 = [255, 0, 128, 127, 1, 254, 64, 192, 33, 66, 99, 132, 165, 198, 231, 17]
                b2 = [0, 255, 127, 128, 254, 1, 192, 64, 33, 67, 98, 132, 166, 197, 231, 18]
                for imm in range(8):
                    for preset in [0, 1, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x1234]:
                        m = machine(mod, k={1: preset},
                                    xmm={21: pack(a2)}, mem={0: (16, pack(b2))})
                        # k1{k1}, xmm21, [rax], imm
                        m.step(dec(mod, [0x62, 0xF3, 0x55, 0x01, 0x3E, 0x08, imm]))
                        self.assertEqual(m.k[1], model(a2, b2, imm, preset),
                                         (imm, preset))
if __name__ == "__main__":
    unittest.main()
