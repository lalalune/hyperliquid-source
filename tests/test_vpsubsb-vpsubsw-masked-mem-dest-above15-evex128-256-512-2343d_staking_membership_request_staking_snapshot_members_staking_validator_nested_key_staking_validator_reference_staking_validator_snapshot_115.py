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

class MaskedMemDestAbove15Vpsubsb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x6D, 0x42, 0xE8, 0x48, 0x01], "vpsubsb", 17, ("m", 0, None, 1, 64, False), 64, 2338, 7),
                    ([0x62, 0x21, 0x2D, 0xA3, 0xE9, 0x4C, 0x81, 0x01], "vpsubsw", 25, ("m", 1, 8, 4, 32, False), 32, 3419, 8),
                    ([0x62, 0xE1, 0x7D, 0x02, 0xE8, 0x08], "vpsubsb", 17, ("m", 0, None, 1, 0, False), 16, 2050, 6),
                    ([0x62, 0x61, 0x0D, 0x87, 0xE9, 0x38], "vpsubsw", 31, ("m", 0, None, 1, 0, False), 16, 3919, 6),
                    ([0x62, 0xE1, 0x7D, 0x22, 0xE8, 0x48, 0x01], "vpsubsb", 17, ("m", 0, None, 1, 32, False), 32, 2066, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x6D, 0x42, 0xE8, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE0), (2, 0x6C),
                                 (2, 0x6E), (2, 0x69), (3, 0x40), (3, 0x52),
                                 (3, 0x62), (4, 0x46), (5, 0xC8), (2, 0xED), (4, 0xDA), (4, 0xEA), (1, 0xE2)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpsubsb zmm17{k2}, zmm18, [rax+64] merging signed saturating byte sub
                dest = list(range(64)); srcv = [120, -120, 10, -10] * 16; memv = [-120, 120, 30, -30] * 16
                k = 0xA5A5A5A5A5A5A5A5
                m = machine(mod, zmm={17: packb(dest), 18: packb(srcv)}, k={2: k}, mem={64: (64, packb(memv))})
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0x42, 0xE8, 0x48, 0x01]))
                satb = lambda a, b: max(-128, min(127, a - b))
                want = [satb(srcv[i], memv[i]) if (k >> i) & 1 else dest[i] for i in range(64)]
                self.assertEqual(m.zmm[17], packb(want))
                self.assertEqual(m.xmm[17], packb(want) & ((1 << 128) - 1))
                # vpsubsw ymm25{k3=5}{z}, ymm26, [rcx+r8*4+32] zeroing signed saturating word sub
                srcw = [30000, -30000, 1000, -1000] * 4; memw = [-30000, 30000, 2000, -2000] * 4
                m = machine(mod, zmm={25: packw(list(range(16))), 26: packw(srcw)}, k={3: 5}, regs={1: 0, 8: 0}, mem={32: (32, packw(memw))})
                m.step(dec(mod, [0x62, 0x21, 0x2D, 0xA3, 0xE9, 0x4C, 0x81, 0x01]))
                satw = lambda a, b: max(-32768, min(32767, a - b))
                self.assertEqual(m.zmm[25], packw([satw(srcw[i], memw[i]) if (5 >> i) & 1 else 0 for i in range(16)]))
                # vpsubsb xmm17{k2=0xA5}, xmm16, [rax] merging, upper zeroed, 127-(-128) saturates to 127
                dest16 = list(range(16))
                m = machine(mod, zmm={17: packb(dest16) | (0xFF << 200), 16: packb([127] * 16)}, k={2: 0xA5}, mem={0: (16, packb([128] * 16))})
                m.step(dec(mod, [0x62, 0xE1, 0x7D, 0x02, 0xE8, 0x08]))
                self.assertEqual(m.zmm[17], packb([127 if (0xA5 >> i) & 1 else dest16[i] for i in range(16)]))
                # vpsubsw xmm31{k7=3}{z}, xmm30, [rax] zeroing, both saturation ends
                m = machine(mod, zmm={31: packw([1] * 8), 30: packw([32767, -32768, 3, 4, 5, 6, 7, 8])}, k={7: 3}, mem={0: (16, packw([-32768, 32767, 4, 5, 6, 7, 8, 9]))})
                m.step(dec(mod, [0x62, 0x61, 0x0D, 0x87, 0xE9, 0x38]))
                self.assertEqual(m.zmm[31], packw([32767, -32768, 0, 0, 0, 0, 0, 0]))
if __name__ == "__main__":
    unittest.main()
