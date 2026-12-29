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
def s16(v): return v - 65536 if v >= 32768 else v

class MaskedMemDestAbove15Vpack(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x6D, 0x42, 0x63, 0x48, 0x01], "vpacksswb", 17, ("m", 0, None, 1, 64, False), 64, 4642, 7),
                    ([0x62, 0x21, 0x2D, 0xA3, 0x6B, 0x4C, 0x81, 0x01], "vpackssdw", 25, ("m", 1, 8, 4, 32, False), 32, 6747, 8),
                    ([0x62, 0xE1, 0x7D, 0x02, 0x67, 0x08], "vpackuswb", 17, ("m", 0, None, 1, 0, False), 16, 4226, 6),
                    ([0x62, 0x61, 0x0D, 0x87, 0x63, 0x38], "vpacksswb", 31, ("m", 0, None, 1, 0, False), 16, 7695, 6),
                    ([0x62, 0xE1, 0x7D, 0x22, 0x67, 0x48, 0x01], "vpackuswb", 17, ("m", 0, None, 1, 32, False), 32, 4242, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x6D, 0x42, 0x63, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE3), (2, 0x6C),
                                 (2, 0x6E), (2, 0x69), (3, 0x40), (3, 0x52),
                                 (3, 0x62), (4, 0x64), (4, 0x66), (5, 0xC8), (2, 0xED)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpacksswb zmm17{k2}, zmm18, [rax+64] merging, mask per byte, low/high halves per 128 chunk
                dest = [0xE0 + i for i in range(64)]
                srcw = [((i * 40503 + 12345) & 0xFFFF) for i in range(32)]
                memw = [((i * 22468 + 40000) & 0xFFFF) for i in range(32)]
                srcw[0] = 0x8000; srcw[1] = 0x7FFF; memw[0] = 0xFF80; memw[1] = 127
                k = 0xA5A5A5A5A5A5A5A5
                m = machine(mod, zmm={17: packb(dest), 18: packw(srcw)}, k={2: k}, mem={64: (64, packw(memw))})
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0x42, 0x63, 0x48, 0x01]))
                def sswb(v): return min(max(s16(v), -128), 127) & 0xFF
                packed = []
                for chunk in range(4):
                    packed += [sswb(srcw[chunk * 8 + i]) for i in range(8)]
                    packed += [sswb(memw[chunk * 8 + i]) for i in range(8)]
                want = [packed[i] if (k >> i) & 1 else dest[i] for i in range(64)]
                self.assertEqual(m.zmm[17], packb(want))
                self.assertEqual(m.xmm[17], packb(want) & ((1 << 128) - 1))
                # vpackssdw ymm25{k3=5}{z}, ymm26, [rcx+r8*4+32] zeroing, mask per word
                srcd = [0x80000000, 0x7FFFFFFF, 30000, 0xFFFF8000] + [1000 * i for i in range(4)]
                memd = [0x00010000, 0xFFFF0000, 32767, 0xFFFF8001] + [2000 * i for i in range(4)]
                packd = lambda vals: sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))
                def ssdw(v):
                    v = v - (1 << 32) if v >= (1 << 31) else v
                    return min(max(v, -32768), 32767) & 0xFFFF
                m = machine(mod, zmm={25: packw(list(range(16))), 26: packd(srcd)}, k={3: 5}, regs={1: 0, 8: 0}, mem={32: (32, packd(memd))})
                m.step(dec(mod, [0x62, 0x21, 0x2D, 0xA3, 0x6B, 0x4C, 0x81, 0x01]))
                packed16 = [ssdw(srcd[i]) for i in range(4)] + [ssdw(memd[i]) for i in range(4)] + [ssdw(srcd[4 + i]) for i in range(4)] + [ssdw(memd[4 + i]) for i in range(4)]
                self.assertEqual(m.zmm[25], packw([packed16[i] if (5 >> i) & 1 else 0 for i in range(16)]))
                # vpackuswb xmm17{k2=0xA5A5}, xmm16, [rax] merging, upper zeroed
                dest16 = [0xE0 + i for i in range(16)]
                src16 = [0x8000, 0x00FF, 0x0100, 0xFFFF, 0, 255, 256, 0x7FFF]
                mem16 = [0xFF00, 10, 300, 0x8000, 1, 2, 3, 4]
                m = machine(mod, zmm={17: packb(dest16) | (0xFF << 200), 16: packw(src16)}, k={2: 0xA5A5}, mem={0: (16, packw(mem16))})
                m.step(dec(mod, [0x62, 0xE1, 0x7D, 0x02, 0x67, 0x08]))
                uswb = lambda v: min(max(s16(v), 0), 255)
                packedb = [uswb(v) for v in src16] + [uswb(v) for v in mem16]
                self.assertEqual(m.zmm[17], packb([packedb[i] if (0xA5A5 >> i) & 1 else dest16[i] for i in range(16)]))
                # vpacksswb xmm31{k7=3}{z}, xmm30, [rax] zeroing
                m = machine(mod, zmm={31: packb([1] * 16), 30: packw([0x8000, 0x7FFF, 3, 4, 5, 6, 7, 8])}, k={7: 3}, mem={0: (16, packw([0xFF80, 127, 4, 5, 6, 7, 8, 9]))})
                m.step(dec(mod, [0x62, 0x61, 0x0D, 0x87, 0x63, 0x38]))
                self.assertEqual(m.zmm[31], packb([0x80, 0x7F] + [0] * 14))
if __name__ == "__main__":
    unittest.main()
