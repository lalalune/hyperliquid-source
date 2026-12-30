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

def machine(mod, k=None, xmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (xmm or {}).items(): m.xmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def pack(lo, hi): return lo | hi << 64
OLD = pack(0xAAAAAAAAAAAAAAAA, 0x5555555555555555)

class MaskedRegDestAbove15Vpopcntq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xFD, 0x0B, 0x55, 0xCD], 17, 5, 3),
                    ([0x62, 0x42, 0xFD, 0x0F, 0x55, 0xFF], 31, 15, 7),
                    ([0x62, 0xE2, 0xFD, 0x09, 0x55, 0xC0], 16, 0, 1),
                    ([0x62, 0x42, 0xFD, 0x0B, 0x55, 0xC0], 24, 8, 3),
                    ([0x62, 0x42, 0xFD, 0x0D, 0x55, 0xC9], 25, 9, 5),
                    ([0x62, 0xE2, 0xFD, 0x0E, 0x55, 0xE4], 20, 4, 6),
                    ([0x62, 0xE2, 0xFD, 0x8B, 0x55, 0xCD], 17, 5, 11),
                ]
                for raw, a, b, cc in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpopcntq", ("x", a), ("x", b), 16, cc, 6))
                base = [0x62, 0xE2, 0xFD, 0x0B, 0x55, 0xCD]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xEA), (2, 0x7D), (2, 0xF5), (2, 0xF9), (2, 0xFC), (2, 0xFE), (3, 0x08), (3, 0x2B), (3, 0x4B), (3, 0x6B), (3, 0x1B), (3, 0x03), (4, 0x54), (4, 0x56), (5, 0x8D), (5, 0x4D), (5, 0x0D)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                srcs = [pack(0, 0xFFFFFFFFFFFFFFFF), pack(0x8000000000000001, 0x0123456789ABCDEF), pack(0x5555555555555555, 0xAAAAAAAAAAAAAAAA)]
                for src in srcs:
                    for mask in [0, 1, 2, 3, 0xFF]:
                        for z in [0, 1]:
                            m = machine(mod, k={3: mask}, xmm={5: src, 17: OLD})
                            m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x0B | z << 7, 0x55, 0xCD]))
                            exp = 0
                            for i in range(2):
                                if mask >> i & 1: lane = bin((src >> (64*i)) & 0xFFFFFFFFFFFFFFFF).count("1")
                                elif z: lane = 0
                                else: lane = (OLD >> (64*i)) & 0xFFFFFFFFFFFFFFFF
                                exp |= lane << (64*i)
                            self.assertEqual(m.xmm[17], exp, (src, mask, z))
                m = machine(mod, k={7: 3}, xmm={15: pack(0xFF, 0xF0F0), 31: OLD})
                m.step(dec(mod, [0x62, 0x42, 0xFD, 0x0F, 0x55, 0xFF]))
                self.assertEqual(m.xmm[31], pack(8, 8))
if __name__ == "__main__": unittest.main()
