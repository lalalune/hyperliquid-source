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

class MaskedMemDestAbove15Vpunpckh(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x6D, 0x42, 0x68, 0x48, 0x01], "vpunpckhbw", 17, ("m", 0, None, 1, 64, False), 64, 4642, 7),
                    ([0x62, 0x21, 0x2D, 0xA3, 0x69, 0x4C, 0x81, 0x01], "vpunpckhwd", 25, ("m", 1, 8, 4, 32, False), 32, 6747, 8),
                    ([0x62, 0xE1, 0x7D, 0x02, 0x6A, 0x08], "vpunpckhdq", 17, ("m", 0, None, 1, 0, False), 16, 4226, 6),
                    ([0x62, 0x61, 0x0D, 0x87, 0x68, 0x38], "vpunpckhbw", 31, ("m", 0, None, 1, 0, False), 16, 7695, 6),
                    ([0x62, 0xE1, 0x7D, 0x22, 0x68, 0x48, 0x01], "vpunpckhbw", 17, ("m", 0, None, 1, 32, False), 32, 4114, 7),
                    ([0x62, 0xE1, 0x6D, 0x42, 0x6A, 0x48, 0x01], "vpunpckhdq", 17, ("m", 0, None, 1, 64, False), 64, 4770, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x6D, 0x42, 0x68, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE3), (2, 0x6C),
                                 (2, 0x6E), (2, 0x69), (2, 0xED), (3, 0x40),
                                 (3, 0x52), (3, 0x62), (4, 0x67), (4, 0x6B),
                                 (4, 0x64), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpunpckhbw zmm17{k2}, zmm18, [rax+64] merging, mask per byte, high bytes per 128 chunk
                dest = [0xE0 + (i & 31) for i in range(64)]
                srcb = [(i * 3 + 1) & 0xFF for i in range(64)]
                memb = [(200 - i) & 0xFF for i in range(64)]
                k = 0xA5A5A5A5A5A5A5A5
                m = machine(mod, zmm={17: packb(dest), 18: packb(srcb)}, k={2: k}, mem={64: (64, packb(memb))})
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0x42, 0x68, 0x48, 0x01]))
                packed = []
                for chunk in range(4):
                    for i in range(8):
                        packed += [srcb[chunk * 16 + 8 + i], memb[chunk * 16 + 8 + i]]
                want = [packed[i] if (k >> i) & 1 else dest[i] for i in range(64)]
                self.assertEqual(m.zmm[17], packb(want))
                self.assertEqual(m.xmm[17], packb(want) & ((1 << 128) - 1))
                # vpunpckhwd ymm25{k3}{z}, ymm26, [rcx+r8*4+32] zeroing, mask per word
                srcw = [1000 + i for i in range(16)]
                memw = [5000 + i for i in range(16)]
                k2 = 0xA5A5
                m = machine(mod, zmm={25: packw(list(range(16))), 26: packw(srcw)}, k={3: k2}, regs={1: 0, 8: 0}, mem={32: (32, packw(memw))})
                m.step(dec(mod, [0x62, 0x21, 0x2D, 0xA3, 0x69, 0x4C, 0x81, 0x01]))
                packedw = []
                for chunk in range(2):
                    for i in range(4):
                        packedw += [srcw[chunk * 8 + 4 + i], memw[chunk * 8 + 4 + i]]
                self.assertEqual(m.zmm[25], packw([packedw[i] if (k2 >> i) & 1 else 0 for i in range(16)]))
                # vpunpckhdq xmm17{k2=5}, xmm16, [rax] merging, mask per dword, upper zeroed
                m = machine(mod, zmm={17: packd([111, 222, 333, 444]) | (0xFF << 200), 16: packd([11, 22, 33, 44])}, k={2: 5}, mem={0: (16, packd([55, 66, 77, 88]))})
                m.step(dec(mod, [0x62, 0xE1, 0x7D, 0x02, 0x6A, 0x08]))
                self.assertEqual(m.zmm[17], packd([33, 222, 44, 444]))
                # vpunpckhbw xmm31{k7=3}{z}, xmm30, [rax] zeroing, mask per byte
                m = machine(mod, zmm={31: packb([1] * 16), 30: packb(list(range(16)))}, k={7: 3}, mem={0: (16, packb([100 + i for i in range(16)]))})
                m.step(dec(mod, [0x62, 0x61, 0x0D, 0x87, 0x68, 0x38]))
                self.assertEqual(m.zmm[31], packb([8, 108] + [0] * 14))
                # vpunpckhdq zmm17{k2=0x8001}, zmm18, [rax+64] merging, mask per dword
                srcd = [100 + i for i in range(16)]
                memd = [900 + i for i in range(16)]
                destd = [7000 + i for i in range(16)]
                m = machine(mod, zmm={17: packd(destd), 18: packd(srcd)}, k={2: 0x8001}, mem={64: (64, packd(memd))})
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0x42, 0x6A, 0x48, 0x01]))
                packedd = []
                for chunk in range(4):
                    for i in range(2):
                        packedd += [srcd[chunk * 4 + 2 + i], memd[chunk * 4 + 2 + i]]
                self.assertEqual(m.zmm[17], packd([packedd[i] if (0x8001 >> i) & 1 else destd[i] for i in range(16)]))
if __name__ == "__main__":
    unittest.main()
