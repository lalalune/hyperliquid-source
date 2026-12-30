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

OLD_B = bytes(0xA5 ^ i for i in range(64))
def packb(b): return int.from_bytes(b, "little")
SCALAR = {0: 0xA6, 1: 0xBEEF, 2: 0x1122334455667788}
def model(kind, mask, width, zero):
    elem = (1, 2, 8)[kind]
    out = bytearray(64)
    for g in range(width // elem):
        dst = g * elem
        if (mask >> g) & 1:
            out[dst:dst + elem] = SCALAR[kind].to_bytes(elem, "little")
        elif not zero:
            out[dst:dst + elem] = OLD_B[dst:dst + elem]
    return packb(bytes(out))

class MaskedMemDestAbove15VpbroadcastbVpbroadcastwVpbroadcastq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x7D, 0x0A, 0x78, 0x48, 0x40], "vpbroadcastb", 17, ("m", 0, None, 1, 64, False), 16, 2, 7),
                    ([0x62, 0x22, 0x7D, 0xAB, 0x78, 0x4C, 0x81, 0x40], "vpbroadcastb", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16, 8),
                    ([0x62, 0x62, 0x7D, 0xCF, 0x78, 0x38], "vpbroadcastb", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32, 6),
                    ([0x62, 0xE2, 0x7D, 0x0A, 0x79, 0x48, 0x20], "vpbroadcastw", 17, ("m", 0, None, 1, 64, False), 16, 2 | 64, 7),
                    ([0x62, 0x22, 0x7D, 0xAB, 0x79, 0x4C, 0x81, 0x20], "vpbroadcastw", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 64, 8),
                    ([0x62, 0x62, 0x7D, 0xCF, 0x79, 0x38], "vpbroadcastw", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 64, 6),
                    ([0x62, 0xE2, 0xFD, 0x0A, 0x59, 0x48, 0x08], "vpbroadcastq", 17, ("m", 0, None, 1, 64, False), 16, 2 | 128, 7),
                    ([0x62, 0x22, 0xFD, 0xAB, 0x59, 0x4C, 0x81, 0x08], "vpbroadcastq", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 128, 8),
                    ([0x62, 0x62, 0xFD, 0xCF, 0x59, 0x38], "vpbroadcastq", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 128, 6),
                    ([0x62, 0xE2, 0x7D, 0x09, 0x78, 0x00], "vpbroadcastb", 16, ("m", 0, None, 1, 0, False), 16, 1, 6),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x7D, 0x0A, 0x78, 0x48, 0x40]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0),
                                 (2, 0x7C), (2, 0x7E), (2, 0x79), (2, 0x75), (2, 0xFD),
                                 (3, 0x08), (3, 0x1A), (3, 0x6A), (3, 0x02),
                                 (4, 0x77), (4, 0x7A), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x62, 0xE2, 0x7D, 0x0A, 0x59, 0x48, 0x08])
                bad.append([0x62, 0xE2, 0xFD, 0x0A, 0x79, 0x48, 0x20])
                bad.append([0x62, 0xE2, 0xFD, 0x0A, 0x78, 0x48, 0x40])
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, zmm={17: packb(OLD_B[:16]) | (0xFF << 200)},
                            k={2: 0x5A5A}, mem={64: (1, SCALAR[0])})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x0A, 0x78, 0x48, 0x40]))
                self.assertEqual(m.zmm[17], model(0, 0x5A5A, 16, False))
                self.assertEqual(m.xmm[17], model(0, 0x5A5A, 16, False))
                m = machine(mod, zmm={25: packb(OLD_B[:32])},
                            k={3: 0xA55AA55A}, regs={1: 0, 8: 0}, mem={64: (1, SCALAR[0])})
                m.step(dec(mod, [0x62, 0x22, 0x7D, 0xAB, 0x78, 0x4C, 0x81, 0x40]))
                self.assertEqual(m.zmm[25], model(0, 0xA55AA55A, 32, True))
                m = machine(mod, zmm={31: packb(OLD_B)},
                            k={7: 0xA55AA55AA55AA55A}, mem={0: (1, SCALAR[0])})
                m.step(dec(mod, [0x62, 0x62, 0x7D, 0xCF, 0x78, 0x38]))
                self.assertEqual(m.zmm[31], model(0, 0xA55AA55AA55AA55A, 64, True))
                m = machine(mod, zmm={17: packb(OLD_B[:16])},
                            k={2: 0xA5}, mem={64: (2, SCALAR[1])})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x0A, 0x79, 0x48, 0x20]))
                self.assertEqual(m.zmm[17], model(1, 0xA5, 16, False))
                m = machine(mod, zmm={25: packb(OLD_B[:32])},
                            k={3: 0x5A5A}, regs={1: 0, 8: 0}, mem={64: (2, SCALAR[1])})
                m.step(dec(mod, [0x62, 0x22, 0x7D, 0xAB, 0x79, 0x4C, 0x81, 0x20]))
                self.assertEqual(m.zmm[25], model(1, 0x5A5A, 32, True))
                m = machine(mod, zmm={31: packb(OLD_B)},
                            k={7: 0xA55AA55A}, mem={0: (2, SCALAR[1])})
                m.step(dec(mod, [0x62, 0x62, 0x7D, 0xCF, 0x79, 0x38]))
                self.assertEqual(m.zmm[31], model(1, 0xA55AA55A, 64, True))
                m = machine(mod, zmm={17: packb(OLD_B[:16])},
                            k={2: 0x2}, mem={64: (8, SCALAR[2])})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x0A, 0x59, 0x48, 0x08]))
                self.assertEqual(m.zmm[17], model(2, 0x2, 16, False))
                m = machine(mod, zmm={25: packb(OLD_B[:32])},
                            k={3: 0x5}, regs={1: 0, 8: 0}, mem={64: (8, SCALAR[2])})
                m.step(dec(mod, [0x62, 0x22, 0xFD, 0xAB, 0x59, 0x4C, 0x81, 0x08]))
                self.assertEqual(m.zmm[25], model(2, 0x5, 32, True))
                m = machine(mod, zmm={31: packb(OLD_B)},
                            k={7: 0xA5}, mem={0: (8, SCALAR[2])})
                m.step(dec(mod, [0x62, 0x62, 0xFD, 0xCF, 0x59, 0x38]))
                self.assertEqual(m.zmm[31], model(2, 0xA5, 64, True))
                row = dec(mod, [0x62, 0xE2, 0x7D, 0x29, 0x79, 0x05, 0x10, 0, 0, 0])
                self.assertEqual((row.op, row.a, row.width), ("vpbroadcastw", ("x", 16), 32))
                row = dec(mod, [0x62, 0xE2, 0xFD, 0x4D, 0x59, 0x25, 0x10, 0, 0, 0])
                self.assertEqual((row.op, row.a, row.width), ("vpbroadcastq", ("x", 20), 64))
if __name__ == "__main__":
    unittest.main()
