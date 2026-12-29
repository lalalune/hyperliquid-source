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

class MaskedMemVpabsDestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x7D, 0x0A, 0x1C, 0x08], ("vpabsb", ("x", 17), ("m", 0, None, 1, 0, False), 16, 2, 6)),
                    ([0x62, 0xE2, 0x7D, 0x8B, 0x1D, 0x48, 0x01], ("vpabsw", ("x", 17), ("m", 0, None, 1, 16, False), 16, 75, 7)),
                    ([0x62, 0xE2, 0x7D, 0x0A, 0x1E, 0x08], ("vpabsd", ("x", 17), ("m", 0, None, 1, 0, False), 16, 130, 6)),
                    ([0x62, 0xE2, 0x7D, 0x2A, 0x1C, 0x48, 0x02], ("vpabsb", ("x", 17), ("m", 0, None, 1, 64, False), 32, 18, 7)),
                    ([0x62, 0x62, 0x7D, 0xAB, 0x1D, 0x48, 0x02], ("vpabsw", ("x", 25), ("m", 0, None, 1, 64, False), 32, 91, 7)),
                    ([0x62, 0x62, 0x7D, 0x29, 0x1E, 0x08], ("vpabsd", ("x", 25), ("m", 0, None, 1, 0, False), 32, 145, 6)),
                    ([0x62, 0xA2, 0x7D, 0x4A, 0x1C, 0x4C, 0x81, 0x01], ("vpabsb", ("x", 17), ("m", 1, 8, 4, 64, False), 64, 34, 8)),
                    ([0x62, 0x62, 0x7D, 0x49, 0x1D, 0x08], ("vpabsw", ("x", 25), ("m", 0, None, 1, 0, False), 64, 97, 6)),
                    ([0x62, 0xE2, 0x7D, 0xCF, 0x1E, 0x48, 0x01], ("vpabsd", ("x", 17), ("m", 0, None, 1, 64, False), 64, 175, 7)),
                    ([0x62, 0x42, 0x7D, 0x49, 0x1E, 0x39], ("vpabsd", ("x", 31), ("m", 9, None, 1, 0, False), 64, 161, 6)),
                ]
                for raw, want in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), want)
                base = [0x62, 0xE2, 0x7D, 0x0A, 0x1C, 0x08]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE0), (1, 0xE3),
                                 (2, 0xFD), (2, 0x75), (2, 0x79), (2, 0x7C),
                                 (2, 0x7E), (3, 0x08), (3, 0x1A), (3, 0x6A),
                                 (3, 0x02), (4, 0x1F), (4, 0x1B), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpabsb xmm17{k2}, [rax] merging, k2=0x5555, -128 -> 128
                m = machine(mod, zmm={17: pack(list(range(16)), 8)},
                            k={2: 0x5555}, mem={0: (16, pack([128] + [246] * 15, 8))})
                m.zmm[17] = (1 << 512) - 1
                m.xmm[17] = pack(list(range(16)), 8)
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x0A, 0x1C, 0x08]))
                self.assertEqual(m.xmm[17], pack([128 if i == 0 else (10 if i % 2 == 0 else i) for i in range(16)], 8))
                self.assertEqual(m.zmm[17], m.xmm[17])
                # vpabsw xmm17{k3}{z}, [rax+16], k3=0xAA, -32768 -> 32768
                m = machine(mod, zmm={17: pack(list(range(8)), 16)},
                            k={3: 0xAA}, mem={16: (16, pack([32768] * 8, 16))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x8B, 0x1D, 0x48, 0x01]))
                self.assertEqual(m.xmm[17], pack([0, 32768, 0, 32768, 0, 32768, 0, 32768], 16))
                # vpabsd ymm25{k1}, [rax] merging, k1=0x5555, INT32_MIN -> 0x80000000
                m = machine(mod, zmm={25: pack(list(range(8)), 32)},
                            k={1: 0x5555}, mem={0: (32, pack([0x80000000] + [0xFFFFFF9C] * 7, 32))})
                m.step(dec(mod, [0x62, 0x62, 0x7D, 0x29, 0x1E, 0x08]))
                self.assertEqual(m.zmm[25], pack([0x80000000 if i == 0 else (100 if i % 2 == 0 else i) for i in range(8)], 32))
                self.assertEqual(m.xmm[25], pack([0x80000000, 1, 100, 3], 32))
                # vpabsb zmm17{k2}, [rcx+r8*4+64] merging, k2 odd lanes, -100 -> 100
                m = machine(mod, zmm={17: pack(list(range(64)), 8)},
                            k={2: 0xAAAAAAAAAAAAAAAA}, regs={1: 0, 8: 0},
                            mem={64: (64, pack([156] * 64, 8))})
                m.step(dec(mod, [0x62, 0xA2, 0x7D, 0x4A, 0x1C, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[17], pack([100 if i % 2 else i for i in range(64)], 8))
                # vpabsw ymm25{k3}{z}, [rax+64], k3=0xAAAA, -10000 -> 10000, upper zeroed
                m = machine(mod, k={3: 0xAAAA}, mem={64: (32, pack([55536] * 16, 16))})
                m.zmm[25] = (1 << 512) - 1
                m.xmm[25] = (1 << 128) - 1
                m.step(dec(mod, [0x62, 0x62, 0x7D, 0xAB, 0x1D, 0x48, 0x02]))
                self.assertEqual(m.zmm[25], pack([10000 if i % 2 else 0 for i in range(16)], 16))
                # vpabsd zmm17{k7}{z}, [rax+64], k7=0xAAAA, -1 -> 1 odd lanes
                m = machine(mod, k={7: 0xAAAA}, mem={64: (64, pack([0xFFFFFFFF] * 16, 32))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0xCF, 0x1E, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], pack([1 if i % 2 else 0 for i in range(16)], 32))
                # vpabsb ymm17{k2}, [rax+64] merging, bits above 255 zeroed, -56 -> 56
                m = machine(mod, k={2: 0x55555555}, mem={64: (32, pack([200] * 32, 8))})
                m.xmm[17] = pack(list(range(16)), 8)
                m.zmm[17] = pack(list(range(32)), 8) | ((1 << 512) - (1 << 256))
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x2A, 0x1C, 0x48, 0x02]))
                self.assertEqual(m.zmm[17], pack([56 if i % 2 == 0 else i for i in range(32)], 8))

if __name__ == "__main__":
    unittest.main()
