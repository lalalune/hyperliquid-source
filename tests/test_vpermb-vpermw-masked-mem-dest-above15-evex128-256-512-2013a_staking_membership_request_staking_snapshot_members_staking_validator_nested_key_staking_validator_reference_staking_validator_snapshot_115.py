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

def packb(vals): return sum((v & 0xFF) << (8 * i) for i, v in enumerate(vals))
def packw(vals): return sum((v & 0xFFFF) << (16 * i) for i, v in enumerate(vals))

class MaskedMemDestAbove15Vpermb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x6D, 0x42, 0x8D, 0x48, 0x01], "vpermb", 17, ("m", 0, None, 1, 64, False), 64, 2338, 7),
                    ([0x62, 0x22, 0xAD, 0xA3, 0x8D, 0x4C, 0x81, 0x01], "vpermw", 25, ("m", 1, 8, 4, 32, False), 32, 3419, 8),
                    ([0x62, 0xE2, 0x7D, 0x02, 0x8D, 0x08], "vpermb", 17, ("m", 0, None, 1, 0, False), 16, 2050, 6),
                    ([0x62, 0x62, 0x8D, 0x87, 0x8D, 0x38], "vpermw", 31, ("m", 0, None, 1, 0, False), 16, 3919, 6),
                    ([0x62, 0xE2, 0x7D, 0x22, 0x8D, 0x48, 0x01], "vpermb", 17, ("m", 0, None, 1, 32, False), 32, 2066, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x6D, 0x42, 0x8D, 0x48, 0x01]
                bad = []
                # dest 0-15 (R'=1), m-mmmm, pp, U, aaa=0 unmasked,
                # b=1 broadcast, L'L=11, other opcode, register source
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (2, 0x6C),
                                 (2, 0x6E), (2, 0x69), (3, 0x40), (3, 0x52),
                                 (3, 0x62), (4, 0x8C), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpermb zmm17{k2}, zmm18, [rax+64] merging
                src = [(i * 3 + 1) & 0xFF for i in range(64)]
                idx = [63 - i for i in range(64)]
                old = [(0xA0 + i) & 0xFF for i in range(64)]
                m = machine(mod, zmm={17: packb(old), 18: packb(idx)},
                            k={2: 0xA5A5A5A5A5A5A5A5}, mem={64: (64, packb(src))})
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0x42, 0x8D, 0x48, 0x01]))
                want = [src[idx[i] & 63] if (0xA5 >> (i % 8)) & 1 else old[i] for i in range(64)]
                self.assertEqual(m.zmm[17], packb(want))
                self.assertEqual(m.xmm[17], packb(want) & ((1 << 128) - 1))
                # vpermw ymm25{k3=5}{z}, ymm26, [rcx+r8*4+32] zeroing
                srcw = [0x1000 + i for i in range(16)]
                idxw = [7, 6, 5, 4, 3, 2, 1, 0] + [15] * 8
                m = machine(mod, zmm={25: (1 << 512) - 1, 26: packw(idxw)},
                            k={3: 5}, regs={1: 0, 8: 0}, mem={32: (32, packw(srcw))})
                m.step(dec(mod, [0x62, 0x22, 0xAD, 0xA3, 0x8D, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], packw([srcw[7], 0, srcw[5]] + [0] * 13))
                # vpermb xmm17{k2}, xmm16, [rax] merging, upper zeroed
                src16 = [0x40 + i for i in range(16)]
                idx16 = [15 - i for i in range(16)]
                m = machine(mod, zmm={17: packb(old), 16: packb(idx16)},
                            k={2: 0x8001}, mem={0: (16, packb(src16))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x02, 0x8D, 0x08]))
                want16 = [src16[15]] + old[1:15] + [src16[0]]
                self.assertEqual(m.zmm[17], packb(want16))
                self.assertEqual(m.xmm[17], packb(want16))
                # vpermw xmm31{k7=3}{z}, xmm30, [rax] zeroing
                m = machine(mod, zmm={31: (1 << 512) - 1, 30: packw([7, 6, 5, 4, 3, 2, 1, 0])},
                            k={7: 3}, mem={0: (16, packw(srcw[:8]))})
                m.step(dec(mod, [0x62, 0x62, 0x8D, 0x87, 0x8D, 0x38]))
                self.assertEqual(m.zmm[31], packw([srcw[7], srcw[6]] + [0] * 6))
if __name__ == "__main__":
    unittest.main()
