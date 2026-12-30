import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
MODULES = [staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115]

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
SRC_B = bytes(0x10 + i for i in range(16))
def packb(b): return int.from_bytes(b, "little")
def model(kind, mask, width, zero):
    elem = (8, 4, 8)[kind]
    out = bytearray(64)
    for g in range(width // elem):
        dst = g * elem
        src = (g % (16 // elem)) * elem
        if (mask >> g) & 1:
            out[dst:dst + elem] = SRC_B[src:src + elem]
        elif not zero:
            out[dst:dst + elem] = OLD_B[dst:dst + elem]
    return packb(bytes(out))

class MaskedMemDestAbove15Vbroadcastf64x2Vbroadcasti32x4Vbroadcasti64x2(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xFD, 0x2A, 0x1A, 0x48, 0x04], "vbroadcastf64x2", 17, ("m", 0, None, 1, 64, False), 32, 2 | 16, 7),
                    ([0x62, 0x22, 0xFD, 0xCB, 0x1A, 0x4C, 0x81, 0x04], "vbroadcastf64x2", 25, ("m", 1, 8, 4, 64, False), 64, 3 | 8 | 32, 8),
                    ([0x62, 0x62, 0xFD, 0xCF, 0x1A, 0x38], "vbroadcastf64x2", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32, 6),
                    ([0x62, 0xE2, 0x7D, 0x2A, 0x5A, 0x48, 0x04], "vbroadcasti32x4", 17, ("m", 0, None, 1, 64, False), 32, 2 | 16 | 64, 7),
                    ([0x62, 0x22, 0x7D, 0xCB, 0x5A, 0x4C, 0x81, 0x04], "vbroadcasti32x4", 25, ("m", 1, 8, 4, 64, False), 64, 3 | 8 | 32 | 64, 8),
                    ([0x62, 0x62, 0x7D, 0xCF, 0x5A, 0x38], "vbroadcasti32x4", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 64, 6),
                    ([0x62, 0xE2, 0xFD, 0x2A, 0x5A, 0x48, 0x04], "vbroadcasti64x2", 17, ("m", 0, None, 1, 64, False), 32, 2 | 16 | 128, 7),
                    ([0x62, 0x22, 0xFD, 0xCB, 0x5A, 0x4C, 0x81, 0x04], "vbroadcasti64x2", 25, ("m", 1, 8, 4, 64, False), 64, 3 | 8 | 32 | 128, 8),
                    ([0x62, 0x62, 0xFD, 0xCF, 0x5A, 0x38], "vbroadcasti64x2", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 128, 6),
                    ([0x62, 0xE2, 0xFD, 0x29, 0x1A, 0x00], "vbroadcastf64x2", 16, ("m", 0, None, 1, 0, False), 32, 1 | 16, 6),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0xFD, 0x2A, 0x1A, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0),
                                 (2, 0x7C), (2, 0x7E), (2, 0xF9), (2, 0xF5),
                                 (3, 0x28), (3, 0x0A), (3, 0x6A), (3, 0x22), (3, 0xEA),
                                 (4, 0x19), (4, 0x1B), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x62, 0xE2, 0x7D, 0x2A, 0x1A, 0x48, 0x04])
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, zmm={17: packb(OLD_B[:32]) | (0xFF << 300)},
                            k={2: 0xA}, mem={64: (16, packb(SRC_B))})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x2A, 0x1A, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(0, 0xA, 32, False))
                m = machine(mod, zmm={25: packb(OLD_B)},
                            k={3: 0xA5}, regs={1: 0, 8: 0}, mem={64: (16, packb(SRC_B))})
                m.step(dec(mod, [0x62, 0x22, 0xFD, 0xCB, 0x1A, 0x4C, 0x81, 0x04]))
                self.assertEqual(m.zmm[25], model(0, 0xA5, 64, True))
                m = machine(mod, zmm={31: packb(OLD_B)},
                            k={7: 0x5A}, mem={0: (16, packb(SRC_B))})
                m.step(dec(mod, [0x62, 0x62, 0xFD, 0xCF, 0x1A, 0x38]))
                self.assertEqual(m.zmm[31], model(0, 0x5A, 64, True))
                m = machine(mod, zmm={17: packb(OLD_B[:32])},
                            k={2: 0xA5}, mem={64: (16, packb(SRC_B))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x2A, 0x5A, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(1, 0xA5, 32, False))
                m = machine(mod, zmm={25: packb(OLD_B)},
                            k={3: 0xA55A}, regs={1: 0, 8: 0}, mem={64: (16, packb(SRC_B))})
                m.step(dec(mod, [0x62, 0x22, 0x7D, 0xCB, 0x5A, 0x4C, 0x81, 0x04]))
                self.assertEqual(m.zmm[25], model(1, 0xA55A, 64, True))
                m = machine(mod, zmm={31: packb(OLD_B)},
                            k={7: 0x5AA5}, mem={0: (16, packb(SRC_B))})
                m.step(dec(mod, [0x62, 0x62, 0x7D, 0xCF, 0x5A, 0x38]))
                self.assertEqual(m.zmm[31], model(1, 0x5AA5, 64, True))
                m = machine(mod, zmm={17: packb(OLD_B[:32])},
                            k={2: 0x5}, mem={64: (16, packb(SRC_B))})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x2A, 0x5A, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(2, 0x5, 32, False))
                m = machine(mod, zmm={25: packb(OLD_B)},
                            k={3: 0xA5}, regs={1: 0, 8: 0}, mem={64: (16, packb(SRC_B))})
                m.step(dec(mod, [0x62, 0x22, 0xFD, 0xCB, 0x5A, 0x4C, 0x81, 0x04]))
                self.assertEqual(m.zmm[25], model(2, 0xA5, 64, True))
                m = machine(mod, zmm={31: packb(OLD_B)},
                            k={7: 0xA5}, mem={0: (16, packb(SRC_B))})
                m.step(dec(mod, [0x62, 0x62, 0xFD, 0xCF, 0x5A, 0x38]))
                self.assertEqual(m.zmm[31], model(2, 0xA5, 64, True))
                row = dec(mod, [0x62, 0xE2, 0x7D, 0x49, 0x5A, 0x05, 0x10, 0, 0, 0])
                self.assertEqual((row.op, row.a, row.width), ("vbroadcasti32x4", ("x", 16), 64))
                row = dec(mod, [0x62, 0xE2, 0xFD, 0x29, 0x5A, 0x25, 0x10, 0, 0, 0])
                self.assertEqual((row.op, row.a, row.width), ("vbroadcasti64x2", ("x", 20), 32))
if __name__ == "__main__":
    unittest.main()
