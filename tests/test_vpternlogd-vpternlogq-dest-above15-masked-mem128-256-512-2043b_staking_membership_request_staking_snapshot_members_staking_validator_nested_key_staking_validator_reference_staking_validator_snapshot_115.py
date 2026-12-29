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

class DestAbove15MaskedVpternlog128256512Mem(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0x6D, 0x02, 0x25, 0x08, 0x96], "vpternlogd", 17, ("m", 0, None, 1, 0, False), 16, 616706, 7),
                    ([0x62, 0xE3, 0x6D, 0x22, 0x25, 0x08, 0x96], "vpternlogd", 17, ("m", 0, None, 1, 0, False), 32, 616722, 7),
                    ([0x62, 0xE3, 0x6D, 0xC2, 0x25, 0x48, 0x01, 0x96], "vpternlogd", 17, ("m", 0, None, 1, 64, False), 64, 616746, 8),
                    ([0x62, 0x23, 0xAD, 0x23, 0x25, 0x4C, 0x81, 0x01, 0xE8], "vpternlogq", 25, ("m", 1, 8, 4, 32, False), 32, 953683, 9),
                    ([0x62, 0x63, 0x2D, 0x87, 0x25, 0x48, 0xFF, 0xFE], "vpternlogd", 25, ("m", 0, None, 1, -16, False), 16, 1043727, 8),
                    ([0x62, 0x63, 0xAD, 0x41, 0x25, 0x08, 0x96], "vpternlogq", 25, ("m", 0, None, 1, 0, False), 64, 617825, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE3, 0x6D, 0x22, 0x25, 0x08, 0x96]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (2, 0x6C), (2, 0x69),
                                 (2, 0x6E), (3, 0x20), (3, 0x32), (3, 0x62),
                                 (4, 0x26), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpternlogd xmm17{k2}, xmm18, [rax], 0x96 EVEX.128; dest is src1, mask 1010 merging, above 127 zeroed
                a = [0xAAAAAAAA, 0x12345678, 0xFFFFFFFF, 0x0F0F0F0F]
                b = [0x55555555, 0x87654321, 0x00000000, 0xF0F0F0F0]
                c = [0xFF00FF00, 0x11111111, 0xAAAAAAAA, 0x33333333]
                m = machine(mod, k={2: 0xA}, zmm={17: pack32(a), 18: pack32(b)},
                            mem={0: (16, pack32(c))})
                m.step(dec(mod, [0x62, 0xE3, 0x6D, 0x02, 0x25, 0x08, 0x96]))
                self.assertEqual(m.zmm[17], pack32([a[0], a[1] ^ b[1] ^ c[1], a[2], a[3] ^ b[3] ^ c[3]]))
                self.assertEqual(m.xmm[17], m.zmm[17])
                # vpternlogd ymm17{k2}, ymm18, [rax], 0x96 EVEX.256; mask 01010101 merging
                a8 = [0xFF000000 + i for i in range(8)]
                b8 = [0x0F0F0000 + (i << 8) for i in range(8)]
                c8 = [0x00FF00FF ^ i for i in range(8)]
                m = machine(mod, k={2: 0x55}, zmm={17: pack32(a8), 18: pack32(b8)},
                            mem={0: (32, pack32(c8))})
                m.step(dec(mod, [0x62, 0xE3, 0x6D, 0x22, 0x25, 0x08, 0x96]))
                exp = [(a8[i] ^ b8[i] ^ c8[i]) & 0xFFFFFFFF if (0x55 >> i) & 1 else a8[i] for i in range(8)]
                self.assertEqual(m.zmm[17], pack32(exp))
                # vpternlogd zmm17{k2}{z}, zmm18, [rax+64], 0x96 EVEX.512; mask 0xA5A5 zeroing
                a16 = [0xFF000000 + i for i in range(16)]
                b16 = [0x0F0F0000 + (i << 8) for i in range(16)]
                c16 = [0x00FF00FF ^ i for i in range(16)]
                m = machine(mod, k={2: 0xA5A5}, zmm={17: pack32(a16), 18: pack32(b16)},
                            mem={64: (64, pack32(c16))})
                m.step(dec(mod, [0x62, 0xE3, 0x6D, 0xC2, 0x25, 0x48, 0x01, 0x96]))
                exp = [(a16[i] ^ b16[i] ^ c16[i]) & 0xFFFFFFFF if (0xA5A5 >> i) & 1 else 0 for i in range(16)]
                self.assertEqual(m.zmm[17], pack32(exp))
                self.assertEqual(m.xmm[17], pack32(exp) & ((1 << 128) - 1))
                # vpternlogq ymm25{k3}, ymm26, [rcx+r8*4+32], 0xE8; mask 0101 merging, SIB + scaled disp8, imm8 majority
                aq = [0xFF00FF00FF00FF00 + i for i in range(4)]
                bq = [0x0F0F0F0F0F0F0F0F ^ (i << 16) for i in range(4)]
                cq = [0x3333333333333333 + i for i in range(4)]
                m = machine(mod, k={3: 0x5}, regs={1: 0, 8: 0},
                            zmm={25: pack64(aq), 26: pack64(bq)},
                            mem={32: (32, pack64(cq))})
                m.step(dec(mod, [0x62, 0x23, 0xAD, 0x23, 0x25, 0x4C, 0x81, 0x01, 0xE8]))
                exp = [((aq[i] & bq[i]) | (aq[i] & cq[i]) | (bq[i] & cq[i])) if (0x5 >> i) & 1 else aq[i] for i in range(4)]
                self.assertEqual(m.zmm[25], pack64(exp))
                # vpternlogd xmm25{k7}{z}, xmm26, [rax-16], 0xFE EVEX.128 zeroing; mask 1010, imm8 OR
                m = machine(mod, k={7: 0xA}, regs={0: 16}, zmm={25: pack32(a), 26: pack32(b)},
                            mem={0: (16, pack32(c))})
                m.step(dec(mod, [0x62, 0x63, 0x2D, 0x87, 0x25, 0x48, 0xFF, 0xFE]))
                self.assertEqual(m.zmm[25], pack32([0, a[1] | b[1] | c[1], 0, a[3] | b[3] | c[3]]))

if __name__ == "__main__":
    unittest.main()
