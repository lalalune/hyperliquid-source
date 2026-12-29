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
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, k=None, zmm=None, mem=None, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def pack64(vals):
    return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i) for i, v in enumerate(vals))

def pack32(vals):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))

class DestAbove15MaskedVpor128256512Mem(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x6D, 0x02, 0xEB, 0x08], "vpord", 17, ("m", 0, None, 1, 0, False), 16, 2306, 6),
                    ([0x62, 0xE1, 0x6D, 0x22, 0xEB, 0x08], "vpord", 17, ("m", 0, None, 1, 0, False), 32, 2322, 6),
                    ([0x62, 0xE1, 0x6D, 0xC2, 0xEB, 0x48, 0x01], "vpord", 17, ("m", 0, None, 1, 64, False), 64, 2346, 7),
                    ([0x62, 0x21, 0xAD, 0x23, 0xEB, 0x4C, 0x81, 0x01], "vporq", 25, ("m", 1, 8, 4, 32, False), 32, 3411, 8),
                    ([0x62, 0x61, 0x2D, 0x87, 0xEB, 0x48, 0xFF], "vpord", 25, ("m", 0, None, 1, -16, False), 16, 3343, 7),
                    ([0x62, 0x61, 0xAD, 0x41, 0xEB, 0x08], "vporq", 25, ("m", 0, None, 1, 0, False), 64, 3425, 6),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x6D, 0x22, 0xEB, 0x08]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (2, 0x6C), (2, 0x69),
                                 (2, 0x6E), (3, 0x20), (3, 0x32), (3, 0x62),
                                 (4, 0xEC), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpord xmm17{k2}, xmm18, [rax] EVEX.128; mask 1010 merging, above 127 zeroed
                old = [0x11111111, 0x22222222, 0x33333333, 0x44444444]
                src = [0x80000000, 0x7FFFFFFF, 0x80000010, 0xF0000000]
                mem = [0x0F0F0F0F, 0x12345678, 0x00FF00FF, 0x0A0A0A0A]
                m = machine(mod, k={2: 0xA}, zmm={17: pack32(old) | (0xDEAD << 128), 18: pack32(src)},
                            mem={0: (16, pack32(mem))})
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0x02, 0xEB, 0x08]))
                self.assertEqual(m.zmm[17], pack32([old[0], src[1] | mem[1], old[2], src[3] | mem[3]]))
                self.assertEqual(m.xmm[17], m.zmm[17])
                # vpord ymm17{k2}, ymm18, [rax] EVEX.256; mask 01010101 merging
                src8 = [0x80000000 + (i << 20) for i in range(8)]
                mem8 = [i * 0x01010101 for i in range(8)]
                old8 = [0x1000 + i for i in range(8)]
                m = machine(mod, k={2: 0x55}, zmm={17: pack32(old8), 18: pack32(src8)},
                            mem={0: (32, pack32(mem8))})
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0x22, 0xEB, 0x08]))
                exp = [(src8[i] | mem8[i]) if (0x55 >> i) & 1 else old8[i] for i in range(8)]
                self.assertEqual(m.zmm[17], pack32(exp))
                # vpord zmm17{k2}{z}, zmm18, [rax+64] EVEX.512; mask 0xA5A5 zeroing
                src16 = [0x80000000 + (i << 20) for i in range(16)]
                mem16 = [i * 0x01010101 for i in range(16)]
                m = machine(mod, k={2: 0xA5A5}, zmm={17: pack32([0x1000 + i for i in range(16)]), 18: pack32(src16)},
                            mem={64: (64, pack32(mem16))})
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0xC2, 0xEB, 0x48, 0x01]))
                exp = [(src16[i] | mem16[i]) if (0xA5A5 >> i) & 1 else 0 for i in range(16)]
                self.assertEqual(m.zmm[17], pack32(exp))
                self.assertEqual(m.xmm[17], pack32(exp) & ((1 << 128) - 1))
                # vporq ymm25{k3}, ymm26, [rcx+r8*4+32]; mask 0101 merging, SIB + scaled disp8
                oldq = [0x1111111111111111, 0x2222222222222222, 0x3333333333333333, 0x4444444444444444]
                srcq = [0x8000000000000000, 0x7FFFFFFFFFFFFFFF, 0x8000000000000010, 0xF000000000000000]
                memq = [0x0F0F0F0F0F0F0F0F, 0x1234567812345678, 0x00FF00FF00FF00FF, 0x0A0A0A0A0A0A0A0A]
                m = machine(mod, k={3: 0x5}, regs={1: 0, 8: 0},
                            zmm={25: pack64(oldq), 26: pack64(srcq)},
                            mem={32: (32, pack64(memq))})
                m.step(dec(mod, [0x62, 0x21, 0xAD, 0x23, 0xEB, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], pack64([srcq[0] | memq[0], oldq[1], srcq[2] | memq[2], oldq[3]]))
                # vpord xmm25{k7}{z}, xmm26, [rax-16] EVEX.128 zeroing; mask 1010
                m = machine(mod, k={7: 0xA}, regs={0: 16}, zmm={25: pack32(old), 26: pack32(src)},
                            mem={0: (16, pack32(mem))})
                m.step(dec(mod, [0x62, 0x61, 0x2D, 0x87, 0xEB, 0x48, 0xFF]))
                self.assertEqual(m.zmm[25], pack32([0, src[1] | mem[1], 0, src[3] | mem[3]]))

if __name__ == "__main__":
    unittest.main()
