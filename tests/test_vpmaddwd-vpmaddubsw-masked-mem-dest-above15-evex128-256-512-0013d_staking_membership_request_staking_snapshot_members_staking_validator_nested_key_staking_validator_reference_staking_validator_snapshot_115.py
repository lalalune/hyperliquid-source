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

class MaskedMemDestAbove15Vpmaddwd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x6D, 0x42, 0xF5, 0x48, 0x01], "vpmaddwd", 17, ("m", 0, None, 1, 64, False), 64, 2338, 7),
                    ([0x62, 0x22, 0x2D, 0xA3, 0x04, 0x4C, 0x81, 0x01], "vpmaddubsw", 25, ("m", 1, 8, 4, 32, False), 32, 3419, 8),
                    ([0x62, 0xE1, 0x7D, 0x02, 0xF5, 0x08], "vpmaddwd", 17, ("m", 0, None, 1, 0, False), 16, 2050, 6),
                    ([0x62, 0x62, 0x0D, 0x87, 0x04, 0x38], "vpmaddubsw", 31, ("m", 0, None, 1, 0, False), 16, 3919, 6),
                    ([0x62, 0xE1, 0x7D, 0x22, 0xF5, 0x48, 0x01], "vpmaddwd", 17, ("m", 0, None, 1, 32, False), 32, 2066, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x6D, 0x42, 0xF5, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE3), (1, 0xE0), (2, 0x6C),
                                 (2, 0x6E), (2, 0x69), (3, 0x40), (3, 0x52),
                                 (3, 0x62), (4, 0x04), (5, 0xC8), (2, 0xED), (4, 0xF4), (4, 0xE8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpmaddwd zmm17{k2}, zmm18, [rax+64] merging, mask per dword, lane0 overflow wraps
                dest = list(range(16)); srcw = [100, -200, 300, -400] * 8; memw = [-500, 600, -700, 800] * 8
                srcw[0] = srcw[1] = memw[0] = memw[1] = -32768
                k = 0xA5A5
                m = machine(mod, zmm={17: packd(dest), 18: packw(srcw)}, k={2: k}, mem={64: (64, packw(memw))})
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0x42, 0xF5, 0x48, 0x01]))
                madd = lambda a, b, c, d: ((a * c + b * d + (1 << 31)) % (1 << 32)) - (1 << 31)
                want = [madd(srcw[2*i], srcw[2*i+1], memw[2*i], memw[2*i+1]) if (k >> i) & 1 else dest[i] for i in range(16)]
                self.assertEqual(want[0], -2147483648)
                self.assertEqual(m.zmm[17], packd(want))
                self.assertEqual(m.xmm[17], packd(want) & ((1 << 128) - 1))
                # vpmaddubsw ymm25{k3=5}{z}, ymm26, [rcx+r8*4+32] zeroing, mask per word, both saturation ends
                srcb = [255, 255, 10, 20] * 8; memb = [127, 127, -128, -128] * 8
                memb[4] = memb[5] = -128; srcb[4] = srcb[5] = 255
                m = machine(mod, zmm={25: packw(list(range(16))), 26: packb(srcb)}, k={3: 5}, regs={1: 0, 8: 0}, mem={32: (32, packb(memb))})
                m.step(dec(mod, [0x62, 0x22, 0x2D, 0xA3, 0x04, 0x4C, 0x81, 0x01]))
                sat = lambda a, b, c, d: max(-32768, min(32767, a * c + b * d))
                self.assertEqual(m.zmm[25], packw([sat(srcb[2*i], srcb[2*i+1], memb[2*i], memb[2*i+1]) if (5 >> i) & 1 else 0 for i in range(16)]))
                self.assertEqual((m.zmm[25] & 0xFFFF, (m.zmm[25] >> 32) & 0xFFFF), (32767, 32768))
                # vpmaddwd xmm17{k2=5}, xmm16, [rax] merging, upper zeroed, mask per dword (4 lanes)
                dest4 = [11, 22, 33, 44]
                m = machine(mod, zmm={17: packd(dest4) | (0xFF << 200), 16: packw([2, 3, 4, 5, 6, 7, 8, 9])}, k={2: 5}, mem={0: (16, packw([10, 20, 30, 40, 50, 60, 70, 80]))})
                m.step(dec(mod, [0x62, 0xE1, 0x7D, 0x02, 0xF5, 0x08]))
                self.assertEqual(m.zmm[17], packd([2*10+3*20, 22, 6*50+7*60, 44]))
                # vpmaddubsw xmm31{k7=3}{z}, xmm30, [rax] zeroing, unsigned src x signed mem
                m = machine(mod, zmm={31: packw([1] * 8), 30: packb([255, 0, 200, 100, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16])}, k={7: 3}, mem={0: (16, packb([-1, 5, 2, -3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]))})
                m.step(dec(mod, [0x62, 0x62, 0x0D, 0x87, 0x04, 0x38]))
                self.assertEqual(m.zmm[31], packw([-255, 200*2+100*(-3), 0, 0, 0, 0, 0, 0]))
if __name__ == "__main__":
    unittest.main()
