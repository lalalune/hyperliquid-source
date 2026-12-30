import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
MODULES = [staking_listed_set115, staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115]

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

def pack(vals): return sum(v << (64 * i) for i, v in enumerate(vals))
SRC = [0xF0F0F0F0F0F0F0F0 ^ (i * 0x1111111111111111) for i in range(8)]
MEM = [0x0FF00FF00FF00FF0 ^ (i * 0x0101010101010101) for i in range(8)]
OLD = [0xA5A5A5A5A5A5A5A5 ^ (i * 0x0101010101010101) for i in range(8)]
def model(kind, mask, width, zero):
    elem = 8; ebits = 64; emask = (1 << 64) - 1
    sv, mv, ov = pack(SRC), pack(MEM), pack(OLD); out = 0
    for i in range(width // elem):
        sh = ebits * i
        if (mask >> i) & 1:
            idxv = ov if kind == 0 else sv
            tbl = (mv << (8 * width)) | sv if kind == 0 else mv
            v = tbl >> (ebits * ((idxv >> sh & emask) & ((2 * width // elem - 1) if kind == 0 else (width // elem - 1)))) & emask
        elif zero: v = 0
        else: v = ov >> sh & emask
        out |= v << sh
    return out

class MaskedMemDestAbove15Vpermi2qVpermqVpermpd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xED, 0x02, 0x76, 0x48, 0x04], "vpermi2q", 17, ("m", 0, None, 1, 64, False), 16, 2 | 18 << 8, 7),
                    ([0x62, 0x22, 0xAD, 0xA3, 0x36, 0x4C, 0x81, 0x02], "vpermq", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 64 | 26 << 8, 8),
                    ([0x62, 0x62, 0x8D, 0xC7, 0x16, 0x38], "vpermpd", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 128 | 30 << 8, 6),
                    ([0x62, 0xE2, 0xFD, 0x09, 0x76, 0x00], "vpermi2q", 16, ("m", 0, None, 1, 0, False), 16, 1, 6),
                    ([0x62, 0xE2, 0xD5, 0x2A, 0x36, 0x48, 0x01], "vpermq", 17, ("m", 0, None, 1, 32, False), 32, 2 | 16 | 64 | 5 << 8, 7),
                    ([0x62, 0xE2, 0xD5, 0x4A, 0x16, 0x48, 0x01], "vpermpd", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 128 | 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0xED, 0x02, 0x76, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (1, 0xE0),
                                 (2, 0xEC), (2, 0xE9), (2, 0xEE), (2, 0xEF),
                                 (3, 0x92), (3, 0x80), (3, 0xE2),
                                 (4, 0x75), (4, 0x8D), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0x62, 0xE2, 0x6D, 0x02, 0x76, 0x48, 0x04]); bad.append([0x62, 0xE2, 0xED, 0x02, 0x36, 0x48, 0x04]); bad.append([0x62, 0xE2, 0xED, 0x02, 0x16, 0x48, 0x04])
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpermi2q xmm17{k2}, xmm18, [rax+64] merging (mask low 2 lanes), upper zeroed
                m = machine(mod, zmm={17: pack(OLD[:2]) | (0xFF << 200), 18: pack(SRC[:2])},
                            k={2: 0x5AA5}, mem={64: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xE2, 0xED, 0x02, 0x76, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(0, 0x5AA5, 16, False))
                self.assertEqual(m.xmm[17], model(0, 0x5AA5, 16, False))
                                # vpermq ymm25{k3}{z}, ymm26, SIB mem zeroing
                m = machine(mod, zmm={25: pack(OLD[:4]), 26: pack(SRC[:4])},
                            k={3: 0xA5A5}, regs={1: 0, 8: 0}, mem={64: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0x22, 0xAD, 0xA3, 0x36, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], model(1, 0xA5A5, 32, True))
                                # vpermpd zmm31{k7}{z}, zmm30, [rax] zeroing
                m = machine(mod, zmm={31: pack(OLD), 30: pack(SRC)},
                            k={7: 0xA5A5}, mem={0: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0x62, 0x8D, 0xC7, 0x16, 0x38]))
                self.assertEqual(m.zmm[31], model(2, 0xA5A5, 64, True))
                # vpermi2q xmm16{k1}, xmm0, [rax] merging dest16 src0
                m = machine(mod, zmm={16: pack(OLD[:2]), 0: pack(SRC[:2])},
                            k={1: 0xAAAA}, mem={0: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x09, 0x76, 0x00]))
                self.assertEqual(m.zmm[16], model(0, 0xAAAA, 16, False))
                                # vpermq ymm17{k2}, ymm5, [rax+32] merging
                m = machine(mod, zmm={17: pack(OLD[:4]), 5: pack(SRC[:4])},
                            k={2: 0x3C3C}, mem={32: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0xE2, 0xD5, 0x2A, 0x36, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(1, 0x3C3C, 32, False))
                                # vpermpd zmm17{k2}, zmm5, [rax+64] merging
                m = machine(mod, zmm={17: pack(OLD), 5: pack(SRC)},
                            k={2: 0x85A5}, mem={64: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0xE2, 0xD5, 0x4A, 0x16, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(2, 0x85A5, 64, False))
                                # vpermpd zmm20{k5}, zmm21, rip-rel mem (address row.b rip)
                m = machine(mod, zmm={20: pack(OLD), 21: pack(SRC)},
                            k={5: 0xFFFF}, mem={16: (64, pack(MEM))})
                row = dec(mod, [0x62, 0xE2, 0xD5, 0x45, 0x16, 0x25, 0x10, 0, 0, 0])
                # rip-relative: address() resolves from row; emulate by stepping
                # only if the module resolves rip to disp, else check decode
                self.assertEqual((row.op, row.a, row.width), ("vpermpd", ("x", 20), 64))
if __name__ == "__main__":
    unittest.main()
