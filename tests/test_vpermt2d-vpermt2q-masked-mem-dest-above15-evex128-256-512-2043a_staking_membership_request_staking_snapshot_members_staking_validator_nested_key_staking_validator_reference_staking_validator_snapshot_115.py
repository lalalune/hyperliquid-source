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

def packd(vals): return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))
def packq(vals): return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i) for i, v in enumerate(vals))

class MaskedMemDestAbove15Vpermt2d(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x6D, 0x42, 0x7E, 0x48, 0x01], "vpermt2d", 17, ("m", 0, None, 1, 64, False), 64, 2338, 7),
                    ([0x62, 0x22, 0xAD, 0xA3, 0x7E, 0x4C, 0x81, 0x01], "vpermt2q", 25, ("m", 1, 8, 4, 32, False), 32, 3419, 8),
                    ([0x62, 0xE2, 0x7D, 0x02, 0x7E, 0x08], "vpermt2d", 17, ("m", 0, None, 1, 0, False), 16, 2050, 6),
                    ([0x62, 0x62, 0x8D, 0x87, 0x7E, 0x38], "vpermt2q", 31, ("m", 0, None, 1, 0, False), 16, 3919, 6),
                    ([0x62, 0xE2, 0x7D, 0x22, 0x7E, 0x48, 0x01], "vpermt2d", 17, ("m", 0, None, 1, 32, False), 32, 2066, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x6D, 0x42, 0x7E, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (2, 0x6C),
                                 (2, 0x6E), (2, 0x69), (3, 0x40), (3, 0x52),
                                 (3, 0x62), (4, 0x7D), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpermt2d zmm17{k2}, zmm18, [rax+64] merging:
                # table = old zmm17 (low) ++ memory (high)
                dest = [0x100 + i for i in range(16)]
                mem = [0x200 + i for i in range(16)]
                idx = [31, 0, 17, 16, 15, 1, 30, 2, 29, 3, 28, 4, 27, 5, 26, 6]
                m = machine(mod, zmm={17: packd(dest), 18: packd(idx)},
                            k={2: 0xA5A5}, mem={64: (64, packd(mem))})
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0x42, 0x7E, 0x48, 0x01]))
                table = dest + mem
                want = [table[idx[i] & 31] if (0xA5A5 >> i) & 1 else dest[i] for i in range(16)]
                self.assertEqual(m.zmm[17], packd(want))
                self.assertEqual(m.xmm[17], packd(want) & ((1 << 128) - 1))
                # vpermt2q ymm25{k3=5}{z}, ymm26, [rcx+r8*4+32] zeroing
                destq = [0x1000 + i for i in range(4)]
                memq = [0x2000 + i for i in range(4)]
                m = machine(mod, zmm={25: packq(destq), 26: packq([7, 6, 5, 4])},
                            k={3: 5}, regs={1: 0, 8: 0}, mem={32: (32, packq(memq))})
                m.step(dec(mod, [0x62, 0x22, 0xAD, 0xA3, 0x7E, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], packq([memq[3], 0, memq[1], 0]))
                # vpermt2d xmm17{k2=0b1010}, xmm16, [rax] merging, upper zeroed
                dest16 = [0x100 + i for i in range(4)]
                mem16 = [0x200 + i for i in range(4)]
                m = machine(mod, zmm={17: packd(dest16) | (0xFF << 200), 16: packd([7, 6, 5, 4])},
                            k={2: 0b1010}, mem={0: (16, packd(mem16))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x02, 0x7E, 0x08]))
                self.assertEqual(m.zmm[17], packd([dest16[0], mem16[2], dest16[2], mem16[0]]))
                self.assertEqual(m.xmm[17], packd([dest16[0], mem16[2], dest16[2], mem16[0]]))
                # vpermt2q xmm31{k7=3}{z}, xmm30, [rax] zeroing
                m = machine(mod, zmm={31: packq([0x1000, 0x1001]), 30: packq([3, 2])},
                            k={7: 3}, mem={0: (16, packq([0x2000, 0x2001]))})
                m.step(dec(mod, [0x62, 0x62, 0x8D, 0x87, 0x7E, 0x38]))
                self.assertEqual(m.zmm[31], packq([0x2001, 0x2000]))
if __name__ == "__main__":
    unittest.main()
