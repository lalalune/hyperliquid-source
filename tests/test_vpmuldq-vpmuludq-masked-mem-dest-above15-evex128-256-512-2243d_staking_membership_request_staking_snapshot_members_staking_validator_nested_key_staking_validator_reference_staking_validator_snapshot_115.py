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
def sprod(a, b):
    a = a - (1 << 32) if a & 0x80000000 else a
    b = b - (1 << 32) if b & 0x80000000 else b
    return (a * b) & 0xFFFFFFFFFFFFFFFF

class MaskedMemDestAbove15Vpmuldq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xED, 0x42, 0x28, 0x48, 0x01], "vpmuldq", 17, ("m", 0, None, 1, 64, False), 64, 2402, 7),
                    ([0x62, 0x21, 0xAD, 0xA3, 0xF4, 0x4C, 0x81, 0x01], "vpmuludq", 25, ("m", 1, 8, 4, 32, False), 32, 3355, 8),
                    ([0x62, 0xE2, 0xFD, 0x02, 0x28, 0x08], "vpmuldq", 17, ("m", 0, None, 1, 0, False), 16, 2114, 6),
                    ([0x62, 0x61, 0x8D, 0x87, 0xF4, 0x38], "vpmuludq", 31, ("m", 0, None, 1, 0, False), 16, 3855, 6),
                    ([0x62, 0xE2, 0xFD, 0x22, 0x28, 0x48, 0x01], "vpmuldq", 17, ("m", 0, None, 1, 32, False), 32, 2130, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0xED, 0x42, 0x28, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE0), (1, 0xE1),
                                 (2, 0xEC), (2, 0xEE), (2, 0xE9), (2, 0x6D),
                                 (3, 0x40), (3, 0x52), (3, 0x62), (4, 0xF4),
                                 (4, 0x29), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpmuldq zmm17{k2=0xA5}, zmm18, [rax+64] merging; odd dwords junk
                dest = [0x1000 + i for i in range(8)]
                srcv = [0xFFFFFFFE - i * 0x11111111 for i in range(8)]
                memv = [3 + i * 7 for i in range(8)]
                srcd = [x for v in srcv for x in (v, 0xDEADBEEF)]
                memd = [x for v in memv for x in (v, 0x12345678)]
                m = machine(mod, zmm={17: packq(dest), 18: packd(srcd)},
                            k={2: 0xA5}, mem={64: (64, packd(memd))})
                m.step(dec(mod, [0x62, 0xE2, 0xED, 0x42, 0x28, 0x48, 0x01]))
                want = [sprod(srcv[i], memv[i]) if (0xA5 >> i) & 1 else dest[i] for i in range(8)]
                self.assertEqual(m.zmm[17], packq(want))
                self.assertEqual(m.xmm[17], packq(want) & ((1 << 128) - 1))
                # vpmuludq ymm25{k3=5}{z}, ymm26, [rcx+r8*4+32] zeroing
                srcu = [0xFFFFFFFF, 0x80000000, 0x12345678, 5]
                memu = [0xFFFFFFFF, 2, 0x10, 7]
                m = machine(mod, zmm={25: packq([0x1000 + i for i in range(4)]),
                                       26: packd([x for v in srcu for x in (v, 9)])},
                            k={3: 5}, regs={1: 0, 8: 0},
                            mem={32: (32, packd([x for v in memu for x in (v, 9)]))})
                m.step(dec(mod, [0x62, 0x21, 0xAD, 0xA3, 0xF4, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], packq([srcu[0] * memu[0], 0, srcu[2] * memu[2], 0]))
                # vpmuldq xmm17{k2=0b10}, xmm16, [rax] merging, upper zeroed
                m = machine(mod, zmm={17: packq([0x100, 0x101]) | (0xFF << 200),
                                       16: packd([0xFFFFFFFE, 9, 0x80000000, 9])},
                            k={2: 0b10}, mem={0: (16, packd([3, 9, 0xFFFFFFFF, 9]))})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x02, 0x28, 0x08]))
                self.assertEqual(m.zmm[17], packq([0x100, sprod(0x80000000, 0xFFFFFFFF)]))
                self.assertEqual(m.xmm[17], packq([0x100, sprod(0x80000000, 0xFFFFFFFF)]))
                # vpmuludq xmm31{k7=3}{z}, xmm30, [rax] zeroing
                m = machine(mod, zmm={31: packq([0x1000, 0x1001]),
                                       30: packd([0xFFFFFFFF, 9, 0x12345678, 9])},
                            k={7: 3}, mem={0: (16, packd([0xFFFFFFFF, 9, 0x10, 9]))})
                m.step(dec(mod, [0x62, 0x61, 0x8D, 0x87, 0xF4, 0x38]))
                self.assertEqual(m.zmm[31], packq([0xFFFFFFFE00000001, 0x123456780]))
if __name__ == "__main__":
    unittest.main()
