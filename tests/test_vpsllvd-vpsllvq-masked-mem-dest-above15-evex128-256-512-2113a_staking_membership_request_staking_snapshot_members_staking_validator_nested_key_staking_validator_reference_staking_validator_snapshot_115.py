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

def packd(vals): return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))
def packq(vals): return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i) for i, v in enumerate(vals))

class MaskedMemDestAbove15Vpsllvd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x6D, 0x42, 0x47, 0x48, 0x01], "vpsllvd", 17, ("m", 0, None, 1, 64, False), 64, 2338, 7),
                    ([0x62, 0x22, 0xAD, 0xA3, 0x47, 0x4C, 0x81, 0x01], "vpsllvq", 25, ("m", 1, 8, 4, 32, False), 32, 3419, 8),
                    ([0x62, 0xE2, 0x7D, 0x02, 0x47, 0x08], "vpsllvd", 17, ("m", 0, None, 1, 0, False), 16, 2050, 6),
                    ([0x62, 0x62, 0x8D, 0x87, 0x47, 0x38], "vpsllvq", 31, ("m", 0, None, 1, 0, False), 16, 3919, 6),
                    ([0x62, 0xE2, 0x7D, 0x22, 0x47, 0x48, 0x01], "vpsllvd", 17, ("m", 0, None, 1, 32, False), 32, 2066, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x6D, 0x42, 0x47, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (2, 0x6C),
                                 (2, 0x6E), (2, 0x69), (3, 0x40), (3, 0x52),
                                 (3, 0x62), (4, 0x46), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpsllvd zmm17{k2}, zmm18, [rax+64] merging counts
                dest = [0x100 + i for i in range(16)]
                srcv = [1 << (i % 8) for i in range(16)]
                cnt = list(range(16)); cnt[0] = 32; cnt[2] = 0xFFFFFFFF; cnt[4] = 31
                m = machine(mod, zmm={17: packd(dest), 18: packd(srcv)},
                            k={2: 0xA5A5}, mem={64: (64, packd(cnt))})
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0x42, 0x47, 0x48, 0x01]))
                want = [(0 if cnt[i] >= 32 else (srcv[i] << cnt[i]) & 0xFFFFFFFF)
                        if (0xA5A5 >> i) & 1 else dest[i] for i in range(16)]
                self.assertEqual(m.zmm[17], packd(want))
                self.assertEqual(m.xmm[17], packd(want) & ((1 << 128) - 1))
                # vpsllvq ymm25{k3=5}{z}, ymm26, [rcx+r8*4+32] zeroing
                destq = [0x1000 + i for i in range(4)]
                srcq = [3 << (10 * i) for i in range(4)]
                m = machine(mod, zmm={25: packq(destq), 26: packq(srcq)},
                            k={3: 5}, regs={1: 0, 8: 0},
                            mem={32: (32, packq([64, 20, 63, 60]))})
                m.step(dec(mod, [0x62, 0x22, 0xAD, 0xA3, 0x47, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], packq([0, 0, (srcq[2] << 63) & 0xFFFFFFFFFFFFFFFF, 0]))
                # vpsllvd xmm17{k2=0b1010}, xmm16, [rax] merging, upper zeroed
                dest16 = [0x100 + i for i in range(4)]
                m = machine(mod, zmm={17: packd(dest16) | (0xFF << 200),
                                       16: packd([1, 2, 4, 8])},
                            k={2: 0b1010}, mem={0: (16, packd([1, 2, 32, 3]))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x02, 0x47, 0x08]))
                self.assertEqual(m.zmm[17], packd([dest16[0], 8, dest16[2], 64]))
                self.assertEqual(m.xmm[17], packd([dest16[0], 8, dest16[2], 64]))
                # vpsllvq xmm31{k7=3}{z}, xmm30, [rax] zeroing, count 65
                m = machine(mod, zmm={31: packq([0x1000, 0x1001]),
                                       30: packq([5, 7])},
                            k={7: 3}, mem={0: (16, packq([4, 65]))})
                m.step(dec(mod, [0x62, 0x62, 0x8D, 0x87, 0x47, 0x38]))
                self.assertEqual(m.zmm[31], packq([80, 0]))
if __name__ == "__main__":
    unittest.main()
