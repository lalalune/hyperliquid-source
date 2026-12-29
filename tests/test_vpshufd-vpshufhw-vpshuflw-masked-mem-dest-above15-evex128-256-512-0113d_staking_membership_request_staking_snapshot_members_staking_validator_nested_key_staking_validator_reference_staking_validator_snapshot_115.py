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
def packd(vals): return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))
def packq(vals): return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i) for i, v in enumerate(vals))

class MaskedMemDestAbove15Vpshuf(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x7D, 0x4A, 0x70, 0x48, 0x01, 0x1B], "vpshufd", 17, ("m", 0, None, 1, 64, False), 64, 6946, 8),
                    ([0x62, 0x21, 0x7D, 0xAB, 0x70, 0x4C, 0x81, 0x01, 0xE4], "vpshufd", 25, ("m", 1, 8, 4, 32, False), 32, 58395, 9),
                    ([0x62, 0xE1, 0x7E, 0x4A, 0x70, 0x48, 0x01, 0x1B], "vpshufhw", 17, ("m", 0, None, 1, 64, False), 64, 7010, 8),
                    ([0x62, 0x61, 0x7F, 0x8F, 0x70, 0x38, 0x4E], "vpshuflw", 31, ("m", 0, None, 1, 0, False), 16, 20111, 7),
                    ([0x62, 0xE1, 0x7F, 0x2A, 0x70, 0x48, 0x01, 0x1B], "vpshuflw", 17, ("m", 0, None, 1, 32, False), 32, 7058, 8),
                    ([0x62, 0xE1, 0x7E, 0x0A, 0x70, 0x48, 0x01, 0x1B], "vpshufhw", 17, ("m", 0, None, 1, 16, False), 16, 6978, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x7D, 0x4A, 0x70, 0x48, 0x01, 0x1B]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (2, 0x7C),
                                 (2, 0x75), (2, 0xFD), (2, 0x6D), (3, 0x5A), (3, 0x42),
                                 (3, 0x40), (3, 0x6A), (4, 0x71), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpshufd zmm17{k2=0xA5A5}, [rax+64], 0x1B merging, mask per dword, per-128 chunk shuffle
                dest = [1000 + i for i in range(16)]; memd = [100 + i for i in range(16)]; k = 0xA5A5
                m = machine(mod, zmm={17: packd(dest)}, k={2: k}, mem={64: (64, packd(memd))})
                m.step(dec(mod, [0x62, 0xE1, 0x7D, 0x4A, 0x70, 0x48, 0x01, 0x1B]))
                want = [memd[(i // 4) * 4 + ((0x1B >> (2 * (i % 4))) & 3)] if (k >> i) & 1 else dest[i] for i in range(16)]
                self.assertEqual(m.zmm[17], packd(want))
                self.assertEqual(m.xmm[17], packd(want) & ((1 << 128) - 1))
                # vpshufd ymm25{k3=5}{z}, [rcx+r8*4+32], 0xE4 zeroing identity, mask per dword
                mem8 = [10, 20, 30, 40, 50, 60, 70, 80]
                m = machine(mod, zmm={25: packd(list(range(8)))}, k={3: 5}, regs={1: 0, 8: 0}, mem={32: (32, packd(mem8))})
                m.step(dec(mod, [0x62, 0x21, 0x7D, 0xAB, 0x70, 0x4C, 0x81, 0x01, 0xE4]))
                self.assertEqual(m.zmm[25], packd([mem8[i] if (5 >> i) & 1 else 0 for i in range(8)]))
                # vpshufhw zmm17{k2}, [rax+64], 0x1B merging, mask per word, low words copied high shuffled
                destw = [2000 + i for i in range(32)]; memw = [200 + i for i in range(32)]; kw = 0xA5A5A5A5
                m = machine(mod, zmm={17: packw(destw)}, k={2: kw}, mem={64: (64, packw(memw))})
                m.step(dec(mod, [0x62, 0xE1, 0x7E, 0x4A, 0x70, 0x48, 0x01, 0x1B]))
                shuf = [memw[i] if i % 8 < 4 else memw[(i // 8) * 8 + 4 + ((0x1B >> (2 * (i % 8 - 4))) & 3)] for i in range(32)]
                self.assertEqual(m.zmm[17], packw([shuf[i] if (kw >> i) & 1 else destw[i] for i in range(32)]))
                # vpshuflw xmm31{k7=0x5A}{z}, [rax], 0x4E zeroing, low words shuffled high copied, upper zeroed
                memw8 = [300 + i for i in range(8)]
                m = machine(mod, zmm={31: packw([1] * 8) | (0xFF << 200)}, k={7: 0x5A}, mem={0: (16, packw(memw8))})
                m.step(dec(mod, [0x62, 0x61, 0x7F, 0x8F, 0x70, 0x38, 0x4E]))
                shuf8 = [memw8[(0x4E >> (2 * i)) & 3] if i < 4 else memw8[i] for i in range(8)]
                self.assertEqual(m.zmm[31], packw([shuf8[i] if (0x5A >> i) & 1 else 0 for i in range(8)]))
                # vpshuflw ymm17{k2=0x8001}, [rax+32], 0x1B merging, mask per word
                destw16 = [4000 + i for i in range(16)]; memw16 = [400 + i for i in range(16)]
                m = machine(mod, zmm={17: packw(destw16)}, k={2: 0x8001}, mem={32: (32, packw(memw16))})
                m.step(dec(mod, [0x62, 0xE1, 0x7F, 0x2A, 0x70, 0x48, 0x01, 0x1B]))
                shuf16 = [memw16[(i // 8) * 8 + ((0x1B >> (2 * (i % 8))) & 3)] if i % 8 < 4 else memw16[i] for i in range(16)]
                self.assertEqual(m.zmm[17], packw([shuf16[i] if (0x8001 >> i) & 1 else destw16[i] for i in range(16)]))
if __name__ == "__main__":
    unittest.main()
