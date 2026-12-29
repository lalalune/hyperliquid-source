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

SRCB = [(i * 37 + 5) & 0xFF for i in range(64)]
MEMB = [(i * 91 + 200) & 0xFF for i in range(64)]
OLDB = [0xE0 + (i & 0xF) for i in range(64)]
SRCW = [(i * 4099 + 7) & 0xFFFF for i in range(32)]
MEMW = [(i * 8191 + 60000) & 0xFFFF for i in range(32)]
OLDW = [0xE000 + i for i in range(32)]

def sub_exp(src, mem, old, mask, n, bits, zeroing):
    out = []
    for i in range(n):
        if (mask >> i) & 1:
            out.append((src[i] - mem[i]) & ((1 << bits) - 1))
        elif zeroing:
            out.append(0)
        else:
            out.append(old[i])
    return pack(out, bits)

class DestAbove15MaskedVpsub128256512Mem(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x6D, 0x02, 0xF8, 0x08], "vpsubb", 17, ("m", 0, None, 1, 0, False), 16, 2306, 6),
                    ([0x62, 0xE1, 0x6D, 0x02, 0xF9, 0x08], "vpsubw", 17, ("m", 0, None, 1, 0, False), 16, 2370, 6),
                    ([0x62, 0xE1, 0x6D, 0x22, 0xF8, 0x08], "vpsubb", 17, ("m", 0, None, 1, 0, False), 32, 2322, 6),
                    ([0x62, 0x21, 0x2D, 0xA3, 0xF9, 0x4C, 0x81, 0x01], "vpsubw", 25, ("m", 1, 8, 4, 32, False), 32, 3419, 8),
                    ([0x62, 0x61, 0x2D, 0x87, 0xF8, 0x48, 0xFF], "vpsubb", 25, ("m", 0, None, 1, -16, False), 16, 3343, 7),
                    ([0x62, 0x61, 0x6D, 0x4F, 0xF9, 0x48, 0x01], "vpsubw", 25, ("m", 0, None, 1, 64, False), 64, 359, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x6D, 0x22, 0xF8, 0x08]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (2, 0x6C), (2, 0x69),
                                 (2, 0xEE), (3, 0x20), (3, 0x32), (3, 0x62),
                                 (4, 0xFA), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpsubb xmm17{k2}, xmm18, [rax] EVEX.128 merging, above 127 zeroed
                m = machine(mod, k={2: 0xA55A}, zmm={17: pack(OLDB, 8), 18: pack(SRCB, 8)},
                            mem={0: (16, pack(MEMB, 8))})
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0x02, 0xF8, 0x08]))
                self.assertEqual(m.zmm[17], sub_exp(SRCB, MEMB, OLDB, 0xA55A, 16, 8, False))
                self.assertEqual(m.xmm[17], m.zmm[17])
                # vpsubb ymm17{k2}, ymm18, [rax] EVEX.256 merging
                m = machine(mod, k={2: 0xA5A5A5A5}, zmm={17: pack(OLDB, 8), 18: pack(SRCB, 8)},
                            mem={0: (32, pack(MEMB, 8))})
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0x22, 0xF8, 0x08]))
                self.assertEqual(m.zmm[17], sub_exp(SRCB, MEMB, OLDB, 0xA5A5A5A5, 32, 8, False))
                # vpsubb zmm17{k2}{z}, zmm18, [rax+64] EVEX.512 zeroing
                mask = 0xA5A5A5A5A5A5A5A5
                m = machine(mod, k={2: mask}, zmm={17: pack(OLDB, 8), 18: pack(SRCB, 8)},
                            mem={64: (64, pack(MEMB, 8))})
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0xC2, 0xF8, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], sub_exp(SRCB, MEMB, OLDB, mask, 64, 8, True))
                # vpsubw ymm25{k3}{z}, ymm26, [rcx+r8*4+32] EVEX.256 zeroing, SIB
                m = machine(mod, k={3: 0xA5A5}, regs={1: 0, 8: 0},
                            zmm={25: pack(OLDW, 16), 26: pack(SRCW, 16)},
                            mem={32: (32, pack(MEMW, 16))})
                m.step(dec(mod, [0x62, 0x21, 0x2D, 0xA3, 0xF9, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], sub_exp(SRCW, MEMW, OLDW, 0xA5A5, 16, 16, True))
                # vpsubb xmm25{k7}{z}, xmm26, [rax-16] EVEX.128 zeroing
                m = machine(mod, k={7: 0xA55A}, regs={0: 16}, zmm={25: pack(OLDB, 8), 26: pack(SRCB, 8)},
                            mem={0: (16, pack(MEMB, 8))})
                m.step(dec(mod, [0x62, 0x61, 0x2D, 0x87, 0xF8, 0x48, 0xFF]))
                self.assertEqual(m.zmm[25], sub_exp(SRCB, MEMB, OLDB, 0xA55A, 16, 8, True))
                # vpsubw zmm25{k7}, zmm2, [rax+64] EVEX.512 merging, scaled disp8
                m = machine(mod, k={7: 0xA5A5A5A5}, zmm={25: pack(OLDW, 16), 2: pack(SRCW, 16)},
                            mem={64: (64, pack(MEMW, 16))})
                m.step(dec(mod, [0x62, 0x61, 0x6D, 0x4F, 0xF9, 0x48, 0x01]))
                self.assertEqual(m.zmm[25], sub_exp(SRCW, MEMW, OLDW, 0xA5A5A5A5, 32, 16, False))
                self.assertEqual(m.xmm[25], m.zmm[25] & ((1 << 128) - 1))

if __name__ == "__main__":
    unittest.main()
