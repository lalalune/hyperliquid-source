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

class MaskedMemDestAbove15Vpmovzx(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x7D, 0x4A, 0x33, 0x48, 0x01], "vpmovzxwd", 17, ("m", 0, None, 1, 32, False), 64, 34, 7),
                    ([0x62, 0x22, 0x7D, 0xAB, 0x33, 0x4C, 0x81, 0x01], "vpmovzxwd", 25, ("m", 1, 8, 4, 16, False), 32, 27, 8),
                    ([0x62, 0xE2, 0x7D, 0x0A, 0x34, 0x48, 0x01], "vpmovzxwq", 17, ("m", 0, None, 1, 4, False), 16, 66, 7),
                    ([0x62, 0x62, 0x7D, 0x8F, 0x34, 0x38], "vpmovzxwq", 31, ("m", 0, None, 1, 0, False), 16, 79, 6),
                    ([0x62, 0xE2, 0x7D, 0x2A, 0x35, 0x48, 0x01], "vpmovzxdq", 17, ("m", 0, None, 1, 16, False), 32, 146, 7),
                    ([0x62, 0xE2, 0x7D, 0xCA, 0x35, 0x48, 0x01], "vpmovzxdq", 17, ("m", 0, None, 1, 32, False), 64, 170, 7),
                    ([0x62, 0xE2, 0x7D, 0x4A, 0x34, 0x48, 0x01], "vpmovzxwq", 17, ("m", 0, None, 1, 16, False), 64, 98, 7),
                    ([0x62, 0xE2, 0x7D, 0x0A, 0x35, 0x48, 0x01], "vpmovzxdq", 17, ("m", 0, None, 1, 8, False), 16, 130, 7),
                    ([0x62, 0xE2, 0x7D, 0x0A, 0x33, 0x48, 0x01], "vpmovzxwd", 17, ("m", 0, None, 1, 8, False), 16, 2, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x7D, 0x4A, 0x33, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (1, 0xE0), (2, 0x7C),
                                 (2, 0x7E), (2, 0x79), (2, 0xFD), (2, 0x6D), (3, 0x48),
                                 (3, 0x5A), (3, 0x42), (3, 0x6A), (4, 0x30), (4, 0x36), (4, 0x20), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpmovzxwd zmm17{k2}, [rax+32] merging, mask per dword, 32 memory bytes (16 words)
                dest = [1000 + i for i in range(16)]; memw = [0x8000 + i for i in range(16)]; k = 0xA5A5
                m = machine(mod, zmm={17: packd(dest)}, k={2: k}, mem={32: (32, packw(memw))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x4A, 0x33, 0x48, 0x01]))
                want = [memw[i] if (k >> i) & 1 else dest[i] for i in range(16)]
                self.assertEqual(m.zmm[17], packd(want))
                self.assertEqual(m.xmm[17], packd(want) & ((1 << 128) - 1))
                # vpmovzxwd ymm25{k3=5}{z}, [rcx+r8*4+16] zeroing, mask per dword, 16 memory bytes
                memw8 = [0xFFF0 + i for i in range(8)]
                m = machine(mod, zmm={25: packd(list(range(8)))}, k={3: 5}, regs={1: 0, 8: 0}, mem={16: (16, packw(memw8))})
                m.step(dec(mod, [0x62, 0x22, 0x7D, 0xAB, 0x33, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], packd([memw8[i] if (5 >> i) & 1 else 0 for i in range(8)]))
                # vpmovzxwq xmm17{k2=1}, [rax+4] merging, mask per qword, 4 memory bytes, upper zeroed
                m = machine(mod, zmm={17: packq([111, 222]) | (0xFF << 200)}, k={2: 1}, mem={4: (4, packw([0xABCD, 0x1234]))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x0A, 0x34, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], packq([0xABCD, 222]))
                # vpmovzxwq xmm31{k7=1}{z}, [rax] zeroing, mask per qword, 4 memory bytes
                m = machine(mod, zmm={31: packq([1, 2])}, k={7: 1}, mem={0: (4, packw([0xBEEF, 0xCAFE]))})
                m.step(dec(mod, [0x62, 0x62, 0x7D, 0x8F, 0x34, 0x38]))
                self.assertEqual(m.zmm[31], packq([0xBEEF, 0]))
                # vpmovzxdq zmm17{k2=0x81}, [rax+32] merging, mask per qword, 32 memory bytes (8 dwords)
                destq = [100 + i for i in range(8)]; memd = [0x80000000 + i for i in range(8)]
                m = machine(mod, zmm={17: packq(destq)}, k={2: 0x81}, mem={32: (32, packd(memd))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x4A, 0x35, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], packq([memd[0]] + destq[1:7] + [memd[7]]))
                # vpmovzxdq xmm17{k2=2}{z}, [rax+8] zeroing, mask per qword, 8 memory bytes
                m = machine(mod, zmm={17: packq([9, 9])}, k={2: 2}, mem={8: (8, packd([0xDEADBEEF, 0x12345678]))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x8A, 0x35, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], packq([0, 0x12345678]))
if __name__ == "__main__":
    unittest.main()
