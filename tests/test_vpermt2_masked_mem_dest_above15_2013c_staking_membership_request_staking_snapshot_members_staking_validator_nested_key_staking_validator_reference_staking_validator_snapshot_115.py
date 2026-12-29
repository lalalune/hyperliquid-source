import sys, unittest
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
    data = bytes(raw).ljust(16, b"\x90")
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

def pack(elems, bits):
    return sum(e << (bits * i) for i, e in enumerate(elems))

class MaskedMemPermT2DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x6D, 0x02, 0x7F, 0x08], ("vpermt2ps", ("x", 17), ("m", 0, None, 1, 0, False), 16, 2306, 6)),
                    ([0x62, 0xE2, 0xED, 0x83, 0x7F, 0x48, 0x01], ("vpermt2pd", ("x", 17), ("m", 0, None, 1, 16, False), 16, 2379, 7)),
                    ([0x62, 0xE2, 0x6D, 0x22, 0x7F, 0x48, 0x02], ("vpermt2ps", ("x", 17), ("m", 0, None, 1, 64, False), 32, 2322, 7)),
                    ([0x62, 0x62, 0xAD, 0xA3, 0x7F, 0x48, 0x02], ("vpermt2pd", ("x", 25), ("m", 0, None, 1, 64, False), 32, 3419, 7)),
                    ([0x62, 0xA2, 0x6D, 0x42, 0x7F, 0x4C, 0x81, 0x01], ("vpermt2ps", ("x", 17), ("m", 1, 8, 4, 64, False), 64, 2338, 8)),
                    ([0x62, 0x62, 0xAD, 0x41, 0x7F, 0x08], ("vpermt2pd", ("x", 25), ("m", 0, None, 1, 0, False), 64, 3425, 6)),
                    ([0x62, 0xE2, 0x05, 0x02, 0x7F, 0x08], ("vpermt2ps", ("x", 17), ("m", 0, None, 1, 0, False), 16, 3970, 6)),
                ]
                for raw, want in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), want)
                base = [0x62, 0xE2, 0x6D, 0x02, 0x7F, 0x08]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE6), (2, 0x6C),
                                 (2, 0x69), (3, 0x00), (3, 0x0A), (3, 0x12),
                                 (3, 0x62), (4, 0x7E), (4, 0x7D), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpermt2ps xmm17{k2}, xmm18, [rax] merging; dest holds indices
                m = machine(mod, zmm={17: pack([0xFFFFFF08, 1, 7, 16], 32),
                                      18: pack([100, 101, 102, 103], 32)},
                            k={2: 5}, mem={0: (16, pack([200, 201, 202, 203], 32))})
                m.zmm[17] = (1 << 512) - 1
                m.xmm[17] = pack([0xFFFFFF08, 1, 7, 16], 32)
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0x02, 0x7F, 0x08]))
                self.assertEqual(m.xmm[17], pack([100, 1, 203, 16], 32))
                self.assertEqual(m.zmm[17], m.xmm[17])
                # vpermt2pd xmm17{k3}{z}, xmm18, [rax+16]
                m = machine(mod, zmm={17: pack([3, 2], 64), 18: pack([1000, 1001], 64)},
                            k={3: 2}, mem={16: (16, pack([2000, 2001], 64))})
                m.step(dec(mod, [0x62, 0xE2, 0xED, 0x83, 0x7F, 0x48, 0x01]))
                self.assertEqual(m.xmm[17], pack([0, 2000], 64))
                # vpermt2pd ymm25{k3}{z}, ymm26, [rax+64], k3=0101
                m = machine(mod, zmm={25: pack([0, 1, 6, 3], 64),
                                      26: pack([1000, 1001, 1002, 1003], 64)},
                            k={3: 5}, mem={64: (32, pack([2000, 2001, 2002, 2003], 64))})
                m.step(dec(mod, [0x62, 0x62, 0xAD, 0xA3, 0x7F, 0x48, 0x02]))
                self.assertEqual(m.zmm[25], pack([1000, 0, 2002, 0], 64))
                self.assertEqual(m.xmm[25], pack([1000, 0], 64))
                # vpermt2ps zmm17{k2}, zmm18, [rcx+r8*4+64] merging, k2=0x35
                idx = [31 - i for i in range(16)]
                want = list(idx)
                for lane, v in [(0, 215), (2, 213), (4, 211), (5, 210)]:
                    want[lane] = v
                m = machine(mod, zmm={17: pack(idx, 32),
                                      18: pack([100 + i for i in range(16)], 32)},
                            k={2: 0x35}, regs={1: 0, 8: 0},
                            mem={64: (64, pack([200 + i for i in range(16)], 32))})
                m.step(dec(mod, [0x62, 0xA2, 0x6D, 0x42, 0x7F, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[17], pack(want, 32))
                # vpermt2ps ymm17{k2}, ymm18, [rax+64] merging, upper zeroed
                m = machine(mod, zmm={18: pack([100 + i for i in range(8)], 32)},
                            k={2: 5}, mem={64: (32, pack([200 + i for i in range(8)], 32))})
                m.zmm[17] = (1 << 512) - 1
                m.xmm[17] = pack([8, 1, 7, 16], 32)
                m.zmm[17] = pack([8, 1, 7, 16, 9, 2, 15, 0], 32) | ((1 << 512) - (1 << 256))
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0x22, 0x7F, 0x48, 0x02]))
                self.assertEqual(m.zmm[17], pack([200, 1, 107, 16, 9, 2, 15, 0], 32))
                # vpermt2pd zmm25{k1}, zmm26, [rax] merging, k1=10101010
                idx64 = [15 - i for i in range(8)]
                want64 = list(idx64)
                for lane, v in [(1, 2006), (3, 2004), (5, 2002), (7, 2000)]:
                    want64[lane] = v
                m = machine(mod, zmm={25: pack(idx64, 64),
                                      26: pack([1000 + i for i in range(8)], 64)},
                            k={1: 0xAA},
                            mem={0: (64, pack([2000 + i for i in range(8)], 64))})
                m.step(dec(mod, [0x62, 0x62, 0xAD, 0x41, 0x7F, 0x08]))
                self.assertEqual(m.zmm[25], pack(want64, 64))

if __name__ == "__main__":
    unittest.main()
