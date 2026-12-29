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

class MaskedMemDestAbove15Vpmovsx(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x7D, 0x4A, 0x20, 0x48, 0x01], "vpmovsxbw", 17, ("m", 0, None, 1, 32, False), 64, 34, 7),
                    ([0x62, 0x22, 0x7D, 0xAB, 0x21, 0x4C, 0x81, 0x01], "vpmovsxbd", 25, ("m", 1, 8, 4, 8, False), 32, 91, 8),
                    ([0x62, 0xE2, 0x7D, 0x0A, 0x22, 0x48, 0x01], "vpmovsxbq", 17, ("m", 0, None, 1, 2, False), 16, 130, 7),
                    ([0x62, 0x62, 0x7D, 0x8F, 0x20, 0x38], "vpmovsxbw", 31, ("m", 0, None, 1, 0, False), 16, 15, 6),
                    ([0x62, 0xE2, 0x7D, 0x2A, 0x21, 0x48, 0x01], "vpmovsxbd", 17, ("m", 0, None, 1, 8, False), 32, 82, 7),
                    ([0x62, 0xE2, 0x7D, 0x4A, 0x22, 0x48, 0x01], "vpmovsxbq", 17, ("m", 0, None, 1, 8, False), 64, 162, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x7D, 0x4A, 0x20, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (1, 0xE0), (2, 0x7C),
                                 (2, 0x7E), (2, 0x79), (2, 0xFD), (2, 0x6D), (3, 0x48),
                                 (3, 0x5A), (3, 0x42), (3, 0x6A), (4, 0x33), (4, 0x30), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpmovsxbw zmm17{k2}, [rax+32] merging, mask per word, 32 memory bytes
                dest = [1000 + i for i in range(32)]; memb = [200 - i for i in range(32)]; k = 0xA5A5A5A5
                m = machine(mod, zmm={17: packw(dest)}, k={2: k}, mem={32: (32, packb(memb))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x4A, 0x20, 0x48, 0x01]))
                want = [(memb[i] - 256 if memb[i] & 128 else memb[i]) if (k >> i) & 1 else dest[i] for i in range(32)]
                self.assertEqual(m.zmm[17], packw(want))
                self.assertEqual(m.xmm[17], packw(want) & ((1 << 128) - 1))
                # vpmovsxbd ymm25{k3=5}{z}, [rcx+r8*4+8] zeroing, mask per dword, 8 memory bytes
                memb8 = [10, 200, 30, 0x80, 50, 0xFF, 70, 0x81]
                m = machine(mod, zmm={25: packd(list(range(8)))}, k={3: 5}, regs={1: 0, 8: 0}, mem={8: (8, packb(memb8))})
                m.step(dec(mod, [0x62, 0x22, 0x7D, 0xAB, 0x21, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], packd([(memb8[i] - 256 if memb8[i] & 128 else memb8[i]) if (5 >> i) & 1 else 0 for i in range(8)]))
                # vpmovsxbq xmm17{k2=1}, [rax+2] merging, mask per qword, 2 memory bytes, upper zeroed
                m = machine(mod, zmm={17: packq([111, 222]) | (0xFF << 200)}, k={2: 1}, mem={2: (2, packb([0xAB, 0xCD]))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x0A, 0x22, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], packq([0xAB - 256, 222]))
                # vpmovsxbw xmm31{k7=3}{z}, [rax] zeroing, mask per word, 8 memory bytes
                m = machine(mod, zmm={31: packw([1] * 8)}, k={7: 3}, mem={0: (8, packb([5, 0xF6, 7, 8, 9, 10, 11, 12]))})
                m.step(dec(mod, [0x62, 0x62, 0x7D, 0x8F, 0x20, 0x38]))
                self.assertEqual(m.zmm[31], packw([5, 0xF6 - 256, 0, 0, 0, 0, 0, 0]))
                # vpmovsxbq zmm17{k2=0x81}, [rax+8] merging, mask per qword, 8 memory bytes
                destq = [100 + i for i in range(8)]; membq = [0xCE, 51, 52, 53, 54, 55, 56, 0x80]
                m = machine(mod, zmm={17: packq(destq)}, k={2: 0x81}, mem={8: (8, packb(membq))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x4A, 0x22, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], packq([membq[0] - 256] + destq[1:7] + [membq[7] - 256]))
if __name__ == "__main__":
    unittest.main()
