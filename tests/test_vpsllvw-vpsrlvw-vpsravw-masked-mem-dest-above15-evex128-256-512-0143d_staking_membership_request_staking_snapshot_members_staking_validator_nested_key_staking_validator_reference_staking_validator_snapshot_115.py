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

def packw(vals): return sum((v & 0xFFFF) << (16 * i) for i, v in enumerate(vals))
def s16(v): return v - 65536 if v >= 32768 else v
def sll(v, c): return 0 if c >= 16 else (v << c) & 0xFFFF
def srl(v, c): return 0 if c >= 16 else v >> c
def sra(v, c): return (0xFFFF if v & 0x8000 else 0) if c >= 16 else (s16(v) >> c) & 0xFFFF

class MaskedMemDestAbove15VpsllvwVpsrlvwVpsravw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xED, 0x42, 0x12, 0x48, 0x01], "vpsllvw", 17, ("m", 0, None, 1, 64, False), 64, 4642, 7),
                    ([0x62, 0x22, 0xAD, 0xA3, 0x10, 0x4C, 0x81, 0x01], "vpsrlvw", 25, ("m", 1, 8, 4, 32, False), 32, 6747, 8),
                    ([0x62, 0xE2, 0xED, 0x02, 0x11, 0x48, 0x01], "vpsravw", 17, ("m", 0, None, 1, 16, False), 16, 4738, 7),
                    ([0x62, 0x62, 0x8D, 0x87, 0x12, 0x38], "vpsllvw", 31, ("m", 0, None, 1, 0, False), 16, 7695, 6),
                    ([0x62, 0xE2, 0xED, 0x22, 0x11, 0x48, 0x01], "vpsravw", 17, ("m", 0, None, 1, 32, False), 32, 4754, 7),
                    ([0x62, 0xE2, 0xED, 0x42, 0x10, 0x48, 0x01], "vpsrlvw", 17, ("m", 0, None, 1, 64, False), 64, 4706, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0xED, 0x42, 0x12, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (2, 0xEC),
                                 (2, 0xEE), (2, 0xE9), (2, 0x6D), (3, 0x52),
                                 (3, 0x40), (3, 0x62), (4, 0x13), (4, 0x0F),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpsllvw zmm17{k2}, zmm18, [rax+64] merging, mask per word, counts incl 15/16/17/0xFFFF
                dest = [2000 + i for i in range(32)]
                src = [(0x8000 + i * 0x111) & 0xFFFF for i in range(32)]
                counts = [i % 20 for i in range(32)]; counts[1] = 15; counts[2] = 16; counts[3] = 17; counts[4] = 0xFFFF
                k = 0xA5A5A5A5
                m = machine(mod, zmm={17: packw(dest), 18: packw(src)}, k={2: k}, mem={64: (64, packw(counts))})
                m.step(dec(mod, [0x62, 0xE2, 0xED, 0x42, 0x12, 0x48, 0x01]))
                want = [sll(src[i], counts[i]) if (k >> i) & 1 else dest[i] for i in range(32)]
                self.assertEqual(m.zmm[17], packw(want))
                self.assertEqual(m.xmm[17], packw(want) & ((1 << 128) - 1))
                # vpsrlvw ymm25{k3=5}{z}, ymm26, [rcx+r8*4+32] zeroing, count 16 gives zero
                src16 = [0x8001, 0xFFFF, 0x1234, 0x8000] + [0xF000 + i for i in range(12)]
                cnt16 = [0, 15, 16, 1] + [i % 17 for i in range(12)]
                m = machine(mod, zmm={25: packw(list(range(16))), 26: packw(src16)}, k={3: 5}, regs={1: 0, 8: 0}, mem={32: (32, packw(cnt16))})
                m.step(dec(mod, [0x62, 0x22, 0xAD, 0xA3, 0x10, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], packw([srl(src16[i], cnt16[i]) if (5 >> i) & 1 else 0 for i in range(16)]))
                # vpsravw xmm17{k2=0xA5}, xmm18, [rax+16] merging, sign fill at count>=16, upper zeroed
                dest8 = [3000 + i for i in range(8)]
                src8 = [0x8001, 0x7FFF, 0x8000, 0x00FF, 0xFFFF, 0x4000, 0xC000, 1]
                cnt8 = [1, 15, 16, 0xFFFF, 17, 2, 16, 0]
                m = machine(mod, zmm={17: packw(dest8) | (0xFF << 200), 18: packw(src8)}, k={2: 0xA5}, mem={16: (16, packw(cnt8))})
                m.step(dec(mod, [0x62, 0xE2, 0xED, 0x02, 0x11, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], packw([sra(src8[i], cnt8[i]) if (0xA5 >> i) & 1 else dest8[i] for i in range(8)]))
                # vpsllvw xmm31{k7=3}{z}, xmm30, [rax] zeroing, count 15 then 16
                m = machine(mod, zmm={31: packw([1] * 8), 30: packw([1, 1, 3, 4, 5, 6, 7, 8])}, k={7: 3}, mem={0: (16, packw([15, 16, 1, 2, 3, 4, 5, 6]))})
                m.step(dec(mod, [0x62, 0x62, 0x8D, 0x87, 0x12, 0x38]))
                self.assertEqual(m.zmm[31], packw([0x8000, 0] + [0] * 6))
                # vpsravw ymm17{k2=0x8001}, ymm18, [rax+32] merging
                dest16 = [4000 + i for i in range(16)]
                src16b = [(0x8000 + i * 0x101) & 0xFFFF for i in range(16)]
                cnt16b = [i % 18 for i in range(16)]
                m = machine(mod, zmm={17: packw(dest16), 18: packw(src16b)}, k={2: 0x8001}, mem={32: (32, packw(cnt16b))})
                m.step(dec(mod, [0x62, 0xE2, 0xED, 0x22, 0x11, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], packw([sra(src16b[i], cnt16b[i]) if (0x8001 >> i) & 1 else dest16[i] for i in range(16)]))
if __name__ == "__main__":
    unittest.main()
