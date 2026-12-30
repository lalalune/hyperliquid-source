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
        out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

def model(a_vals, b_vals, mask):
    result = 0
    for i, (a, b) in enumerate(zip(a_vals, b_vals)):
        if a & b == 0:
            result |= 1 << i
    return result & mask & 0xF

class MaskedMemSrcAbove15Vptestnmd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF2, 0x76, 0x02, 0x27, 0x48, 0x04], 1, ("m", 0, None, 1, 64, False), 17 | 2 << 5, 7),
                    ([0x62, 0xB2, 0x06, 0x07, 0x27, 0x5C, 0x81, 0x04], 3, ("m", 1, 8, 4, 64, False), 31 | 7 << 5, 8),
                    ([0x62, 0xF2, 0x7E, 0x01, 0x27, 0x38], 7, ("m", 0, None, 1, 0, False), 16 | 1 << 5, 6),
                    ([0x62, 0xF2, 0x76, 0x03, 0x27, 0x15, 0x10, 0, 0, 0], 2, ("m", None, None, 1, 26, False), 17 | 3 << 5, 10),
                    ([0x62, 0xF2, 0x76, 0x04, 0x27, 0x48, 0xFF], 1, ("m", 0, None, 1, -16, False), 17 | 4 << 5, 7),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vptestnmd", ("k", a), b, 16, cc, size))
                base = [0x62, 0xF2, 0x76, 0x02, 0x27, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0x72), (1, 0xE2), (1, 0xFA), (1, 0xF1), (1, 0xF3), (1, 0xF0),
                                 (2, 0xF6), (2, 0x72), (2, 0x75), (2, 0x74), (2, 0x77),
                                 (3, 0x82), (3, 0x22), (3, 0x42), (3, 0x62), (3, 0x12), (3, 0x0A), (3, 0x00),
                                 (4, 0x26), (4, 0x28), (4, 0x25),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                a_vals = [0xF0F0F0F0, 0x0000FFFF, 0, 0x12345678]
                b_vals = [0x0F0F0F0F, 0xFFFF0000, 0xFFFFFFFF, 0x12345678]
                for mask in [0, 1, 5, 0xA, 0xF, 0xFF]:
                    m = machine(mod, k={1: 0xFFFF, 2: mask},
                                xmm={17: pack(a_vals)}, mem={64: (16, pack(b_vals))})
                    m.step(dec(mod, [0x62, 0xF2, 0x76, 0x02, 0x27, 0x48, 0x04]))
                    self.assertEqual(m.k[1], model(a_vals, b_vals, mask), mask)
                a2 = [0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 1]
                b2 = [0, 0x55555555, 0xAAAAAAAA, 0xFFFFFFFE]
                for preset in range(16):
                    m = machine(mod, k={1: preset},
                                xmm={17: pack(a2)}, mem={0: (16, pack(b2))})
                    # k1{k1}, xmm17, [rax]
                    m.step(dec(mod, [0x62, 0xF2, 0x76, 0x01, 0x27, 0x08]))
                    self.assertEqual(m.k[1], model(a2, b2, preset), preset)
                # src1 xmm31 / xmm16 endpoints
                m = machine(mod, k={7: 0xF}, xmm={31: pack(a_vals)},
                            mem={64: (16, pack(b_vals)), 0: (16, pack(b_vals))})
                m.step(dec(mod, [0x62, 0xF2, 0x06, 0x07, 0x27, 0x48, 0x04]))
                self.assertEqual(m.k[1], model(a_vals, b_vals, 0xF))
if __name__ == "__main__":
    unittest.main()
