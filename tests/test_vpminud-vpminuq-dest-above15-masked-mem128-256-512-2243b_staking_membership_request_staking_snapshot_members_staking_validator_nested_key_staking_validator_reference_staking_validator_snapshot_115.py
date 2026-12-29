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

def pack(vals, bits):
    return sum((v & ((1 << bits) - 1)) << (bits * i) for i, v in enumerate(vals))

SRCD = [(i * 2654435761 + 12345) & 0xFFFFFFFF for i in range(16)]
MEMD = [(i * 2246822519 + 4000000000) & 0xFFFFFFFF for i in range(16)]
OLDD = [0xE0000000 + i for i in range(16)]
SRCQ = [(i * 11400714819323198485 + 123456789) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
MEMQ = [(i * 14029467366897019727 + 17000000000000000000) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
OLDQ = [0xE000000000000000 + i for i in range(8)]

def min_exp(src, mem, old, mask, n, zeroing):
    out = []
    for i in range(n):
        if (mask >> i) & 1:
            out.append(min(src[i], mem[i]))
        elif zeroing:
            out.append(0)
        else:
            out.append(old[i])
    return pack(out, 32 if n > 8 or src is SRCD or src is MEMD else 64)

def min_exp_d(src, mem, old, mask, n, zeroing):
    return pack([min(src[i], mem[i]) if (mask >> i) & 1 else (0 if zeroing else old[i]) for i in range(n)], 32)

def min_exp_q(src, mem, old, mask, n, zeroing):
    return pack([min(src[i], mem[i]) if (mask >> i) & 1 else (0 if zeroing else old[i]) for i in range(n)], 64)

class DestAbove15MaskedVpminu128256512Mem(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x6D, 0x02, 0x3B, 0x08], "vpminud", 17, ("m", 0, None, 1, 0, False), 16, 2306, 6),
                    ([0x62, 0xE2, 0xED, 0x02, 0x3B, 0x08], "vpminuq", 17, ("m", 0, None, 1, 0, False), 16, 2370, 6),
                    ([0x62, 0xE2, 0x6D, 0x22, 0x3B, 0x08], "vpminud", 17, ("m", 0, None, 1, 0, False), 32, 2322, 6),
                    ([0x62, 0x22, 0xAD, 0xA3, 0x3B, 0x4C, 0x81, 0x01], "vpminuq", 25, ("m", 1, 8, 4, 32, False), 32, 3419, 8),
                    ([0x62, 0x62, 0x2D, 0x87, 0x3B, 0x48, 0xFF], "vpminud", 25, ("m", 0, None, 1, -16, False), 16, 3343, 7),
                    ([0x62, 0x62, 0xED, 0x4F, 0x3B, 0x48, 0x01], "vpminuq", 25, ("m", 0, None, 1, 64, False), 64, 359, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x6D, 0x22, 0x3B, 0x08]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (2, 0x6C), (2, 0x69),
                                 (2, 0x6E), (3, 0x20), (3, 0x32), (3, 0x62),
                                 (4, 0x3C), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpminud xmm17{k2}, xmm18, [rax] EVEX.128 merging, above 127 zeroed
                m = machine(mod, k={2: 0xA}, zmm={17: pack(OLDD, 32), 18: pack(SRCD, 32)},
                            mem={0: (16, pack(MEMD, 32))})
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0x02, 0x3B, 0x08]))
                self.assertEqual(m.zmm[17], min_exp_d(SRCD, MEMD, OLDD, 0xA, 4, False))
                self.assertEqual(m.xmm[17], m.zmm[17])
                # vpminud ymm17{k2}, ymm18, [rax] EVEX.256 merging
                m = machine(mod, k={2: 0xA5}, zmm={17: pack(OLDD, 32), 18: pack(SRCD, 32)},
                            mem={0: (32, pack(MEMD, 32))})
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0x22, 0x3B, 0x08]))
                self.assertEqual(m.zmm[17], min_exp_d(SRCD, MEMD, OLDD, 0xA5, 8, False))
                # vpminud zmm17{k2}{z}, zmm18, [rax+64] EVEX.512 zeroing
                m = machine(mod, k={2: 0xA5A5}, zmm={17: pack(OLDD, 32), 18: pack(SRCD, 32)},
                            mem={64: (64, pack(MEMD, 32))})
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0xC2, 0x3B, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], min_exp_d(SRCD, MEMD, OLDD, 0xA5A5, 16, True))
                # vpminuq ymm25{k3}{z}, ymm26, [rcx+r8*4+32] EVEX.256 zeroing, SIB
                m = machine(mod, k={3: 0xA}, regs={1: 0, 8: 0},
                            zmm={25: pack(OLDQ, 64), 26: pack(SRCQ, 64)},
                            mem={32: (32, pack(MEMQ, 64))})
                m.step(dec(mod, [0x62, 0x22, 0xAD, 0xA3, 0x3B, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], min_exp_q(SRCQ, MEMQ, OLDQ, 0xA, 4, True))
                # vpminud xmm25{k7}{z}, xmm26, [rax-16] EVEX.128 zeroing
                m = machine(mod, k={7: 0x5}, regs={0: 16}, zmm={25: pack(OLDD, 32), 26: pack(SRCD, 32)},
                            mem={0: (16, pack(MEMD, 32))})
                m.step(dec(mod, [0x62, 0x62, 0x2D, 0x87, 0x3B, 0x48, 0xFF]))
                self.assertEqual(m.zmm[25], min_exp_d(SRCD, MEMD, OLDD, 0x5, 4, True))
                # vpminuq zmm25{k7}, zmm2, [rax+64] EVEX.512 merging, scaled disp8
                m = machine(mod, k={7: 0xA5}, zmm={25: pack(OLDQ, 64), 2: pack(SRCQ, 64)},
                            mem={64: (64, pack(MEMQ, 64))})
                m.step(dec(mod, [0x62, 0x62, 0xED, 0x4F, 0x3B, 0x48, 0x01]))
                self.assertEqual(m.zmm[25], min_exp_q(SRCQ, MEMQ, OLDQ, 0xA5, 8, False))
                self.assertEqual(m.xmm[25], m.zmm[25] & ((1 << 128) - 1))

if __name__ == "__main__":
    unittest.main()
