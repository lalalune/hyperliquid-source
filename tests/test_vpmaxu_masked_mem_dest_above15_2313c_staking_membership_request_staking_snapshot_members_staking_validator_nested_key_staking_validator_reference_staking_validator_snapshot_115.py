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

class MaskedMemVpmaxuDestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x6D, 0x02, 0xDE, 0x08], ("vpmaxub", ("x", 17), ("m", 0, None, 1, 0, False), 16, 2306, 6)),
                    ([0x62, 0xE2, 0x6D, 0x83, 0x3E, 0x48, 0x01], ("vpmaxuw", ("x", 17), ("m", 0, None, 1, 16, False), 16, 2379, 7)),
                    ([0x62, 0xE1, 0x6D, 0x22, 0xDE, 0x48, 0x02], ("vpmaxub", ("x", 17), ("m", 0, None, 1, 64, False), 32, 2322, 7)),
                    ([0x62, 0x62, 0x2D, 0xA3, 0x3E, 0x48, 0x02], ("vpmaxuw", ("x", 25), ("m", 0, None, 1, 64, False), 32, 3419, 7)),
                    ([0x62, 0xA1, 0x6D, 0x42, 0xDE, 0x4C, 0x81, 0x01], ("vpmaxub", ("x", 17), ("m", 1, 8, 4, 64, False), 64, 2338, 8)),
                    ([0x62, 0x62, 0x2D, 0x41, 0x3E, 0x08], ("vpmaxuw", ("x", 25), ("m", 0, None, 1, 0, False), 64, 3425, 6)),
                    ([0x62, 0xE1, 0x55, 0x0A, 0xDE, 0x08], ("vpmaxub", ("x", 17), ("m", 0, None, 1, 0, False), 16, 642, 6)),
                    ([0x62, 0x62, 0x05, 0x87, 0x3E, 0x08], ("vpmaxuw", ("x", 25), ("m", 0, None, 1, 0, False), 16, 4047, 6)),
                ]
                for raw, want in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), want)
                base = [0x62, 0xE1, 0x6D, 0x02, 0xDE, 0x08]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE3), (2, 0x6C),
                                 (2, 0x69), (2, 0xED), (3, 0x00), (3, 0x12),
                                 (3, 0x62), (4, 0x3E), (4, 0xDD), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0x62, 0xE2, 0x6D, 0x83, 0xDE, 0x48, 0x01])
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpmaxub xmm17{k2}, xmm18, [rax] merging, k2=0x5555
                m = machine(mod, zmm={17: pack(list(range(16)), 8),
                                      18: pack([255] + [100] * 15, 8)},
                            k={2: 0x5555}, mem={0: (16, pack([200] * 16, 8))})
                m.zmm[17] = (1 << 512) - 1
                m.xmm[17] = pack(list(range(16)), 8)
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0x02, 0xDE, 0x08]))
                self.assertEqual(m.xmm[17], pack([255, 1, 200, 3, 200, 5, 200, 7, 200, 9, 200, 11, 200, 13, 200, 15], 8))
                self.assertEqual(m.zmm[17], m.xmm[17])
                # vpmaxuw xmm17{k3}{z}, xmm18, [rax+16], k3=0xAA
                m = machine(mod, zmm={17: pack(list(range(8)), 16),
                                      18: pack([1000, 65535, 1002, 1003, 1004, 1005, 1006, 1007], 16)},
                            k={3: 0xAA}, mem={16: (16, pack([2000 + i for i in range(8)], 16))})
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0x83, 0x3E, 0x48, 0x01]))
                self.assertEqual(m.xmm[17], pack([0, 65535, 0, 2003, 0, 2005, 0, 2007], 16))
                # vpmaxuw ymm25{k3}{z}, ymm26, [rax+64], k3=0x5555
                m = machine(mod, zmm={25: pack(list(range(16)), 16),
                                      26: pack([1000 + i for i in range(16)], 16)},
                            k={3: 0x5555}, mem={64: (32, pack([2000 + i for i in range(16)], 16))})
                m.step(dec(mod, [0x62, 0x62, 0x2D, 0xA3, 0x3E, 0x48, 0x02]))
                self.assertEqual(m.zmm[25], pack([2000 + i if i % 2 == 0 else 0 for i in range(16)], 16))
                self.assertEqual(m.xmm[25], pack([2000, 0, 2002, 0, 2004, 0, 2006, 0], 16))
                # vpmaxub zmm17{k2}, zmm18, [rcx+r8*4+64] merging, k2=0xAAAA... (odd lanes)
                m = machine(mod, zmm={17: pack(list(range(64)), 8),
                                      18: pack([10] * 64, 8)},
                            k={2: 0xAAAAAAAAAAAAAAAA}, regs={1: 0, 8: 0},
                            mem={64: (64, pack([20] * 64, 8))})
                m.step(dec(mod, [0x62, 0xA1, 0x6D, 0x42, 0xDE, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[17], pack([20 if i % 2 else i for i in range(64)], 8))
                # vpmaxub ymm17{k2}, ymm18, [rax+64] merging, bits above 255 zeroed
                m = machine(mod, zmm={18: pack([10] * 32, 8)},
                            k={2: 0x55555555}, mem={64: (32, pack([20] * 32, 8))})
                m.xmm[17] = pack(list(range(16)), 8)
                m.zmm[17] = pack(list(range(32)), 8) | ((1 << 512) - (1 << 256))
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0x22, 0xDE, 0x48, 0x02]))
                self.assertEqual(m.zmm[17], pack([20 if i % 2 == 0 else i for i in range(32)], 8))
                # vpmaxuw zmm25{k1}, zmm26, [rax] merging, k1=0xAAAAAAAA (odd lanes)
                m = machine(mod, zmm={25: pack(list(range(32)), 16),
                                      26: pack([1000 + i for i in range(32)], 16)},
                            k={1: 0xAAAAAAAA}, mem={0: (64, pack([2000 + i for i in range(32)], 16))})
                m.step(dec(mod, [0x62, 0x62, 0x2D, 0x41, 0x3E, 0x08]))
                self.assertEqual(m.zmm[25], pack([2000 + i if i % 2 else i for i in range(32)], 16))
                # vpmaxub xmm17{k2}, xmm5, [rax], k2=0xFFFF, src1 low
                m = machine(mod, zmm={17: pack(list(range(16)), 8),
                                      5: pack([100 + i for i in range(16)], 8)},
                            k={2: 0xFFFF}, mem={0: (16, pack([200 + i for i in range(16)], 8))})
                m.step(dec(mod, [0x62, 0xE1, 0x55, 0x0A, 0xDE, 0x08]))
                self.assertEqual(m.xmm[17], pack([200 + i for i in range(16)], 8))

if __name__ == "__main__":
    unittest.main()
