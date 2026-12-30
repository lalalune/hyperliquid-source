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

SRC_B = bytes((i * 3 + 1) & 0xFF for i in range(64))
MEM_B = bytes((i * 5 + 0x80) & 0xFF for i in range(64))
OLD_B = bytes(0xA5 ^ i for i in range(64))
def packb(b): return int.from_bytes(b, "little")

def model(kind, mask, width, zero):
    elem = (1, 2, 4)[kind]
    out = bytearray(64)
    for lane128 in range(width // 16):
        for ei in range(16 // elem):
            g = lane128 * (16 // elem) + ei
            dst = lane128 * 16 + ei * elem
            if (mask >> g) & 1:
                src = SRC_B if ei % 2 == 0 else MEM_B
                si = lane128 * 16 + (8 // elem + ei // 2) * elem
                out[dst:dst + elem] = src[si:si + elem]
            elif not zero:
                out[dst:dst + elem] = OLD_B[dst:dst + elem]
    return packb(bytes(out))

class MaskedMemDestAbove15VpunpckhbwVpunpckhwdVpunpckhdq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x6D, 0x02, 0x68, 0x48, 0x04], "vpunpckhbw", 17, ("m", 0, None, 1, 64, False), 16, 2 | 18 << 8, 7),
                    ([0x62, 0x21, 0x2D, 0xA3, 0x68, 0x4C, 0x81, 0x02], "vpunpckhbw", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 26 << 8, 8),
                    ([0x62, 0x61, 0x0D, 0xC7, 0x68, 0x38], "vpunpckhbw", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 30 << 8, 6),
                    ([0x62, 0xE1, 0x7D, 0x09, 0x69, 0x00], "vpunpckhwd", 16, ("m", 0, None, 1, 0, False), 16, 1 | 64, 6),
                    ([0x62, 0xE1, 0x55, 0x2A, 0x6A, 0x48, 0x01], "vpunpckhdq", 17, ("m", 0, None, 1, 32, False), 32, 2 | 16 | 128 | 5 << 8, 7),
                    ([0x62, 0xE1, 0x55, 0x4A, 0x6A, 0x48, 0x01], "vpunpckhdq", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 128 | 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x6D, 0x02, 0x68, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE3), (1, 0xE0),
                                 (2, 0xED), (2, 0x6C), (2, 0x6E), (2, 0x69),
                                 (3, 0x12), (3, 0x00), (3, 0x62),
                                 (4, 0x67), (4, 0x6B), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpunpckhbw xmm17{k2=0x5AA5}, xmm18, [rax+64] merging
                m = machine(mod, zmm={17: packb(OLD_B[:16]) | (0xFF << 200), 18: packb(SRC_B[:16])},
                            k={2: 0x5AA5}, mem={64: (16, packb(MEM_B[:16]))})
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0x02, 0x68, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(0, 0x5AA5, 16, False))
                self.assertEqual(m.xmm[17], model(0, 0x5AA5, 16, False))
                # vpunpckhbw ymm25{k3}{z}, ymm26, SIB mem zeroing
                m = machine(mod, zmm={25: packb(OLD_B[:32]), 26: packb(SRC_B[:32])},
                            k={3: 0x0FF0F00F}, regs={1: 0, 8: 0}, mem={64: (32, packb(MEM_B[:32]))})
                m.step(dec(mod, [0x62, 0x21, 0x2D, 0xA3, 0x68, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], model(0, 0x0FF0F00F, 32, True))
                # vpunpckhbw zmm31{k7}{z}, zmm30, [rax] zeroing
                m = machine(mod, zmm={31: packb(OLD_B), 30: packb(SRC_B)},
                            k={7: 0xA55AA55AA55AA55A}, mem={0: (64, packb(MEM_B))})
                m.step(dec(mod, [0x62, 0x61, 0x0D, 0xC7, 0x68, 0x38]))
                self.assertEqual(m.zmm[31], model(0, 0xA55AA55AA55AA55A, 64, True))
                # vpunpckhwd xmm16{k1=0xA5}, xmm0, [rax] merging
                m = machine(mod, zmm={16: packb(OLD_B[:16]), 0: packb(SRC_B[:16])},
                            k={1: 0xA5}, mem={0: (16, packb(MEM_B[:16]))})
                m.step(dec(mod, [0x62, 0xE1, 0x7D, 0x09, 0x69, 0x00]))
                self.assertEqual(m.zmm[16], model(1, 0xA5, 16, False))
                # vpunpckhdq ymm17{k2=0x3C}, ymm5, [rax+32] merging
                m = machine(mod, zmm={17: packb(OLD_B[:32]), 5: packb(SRC_B[:32])},
                            k={2: 0x3C}, mem={32: (32, packb(MEM_B[:32]))})
                m.step(dec(mod, [0x62, 0xE1, 0x55, 0x2A, 0x6A, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(2, 0x3C, 32, False))
                # vpunpckhdq zmm17{k2=0x8005}, zmm5, [rax+64] merging
                m = machine(mod, zmm={17: packb(OLD_B), 5: packb(SRC_B)},
                            k={2: 0x8005}, mem={64: (64, packb(MEM_B))})
                m.step(dec(mod, [0x62, 0xE1, 0x55, 0x4A, 0x6A, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(2, 0x8005, 64, False))
                # vpunpckhwd zmm20{k5}, zmm21, rip-rel decode check
                row = dec(mod, [0x62, 0xE1, 0x55, 0x45, 0x69, 0x25, 0x10, 0, 0, 0])
                self.assertEqual((row.op, row.a, row.width), ("vpunpckhwd", ("x", 20), 64))
if __name__ == "__main__":
    unittest.main()
