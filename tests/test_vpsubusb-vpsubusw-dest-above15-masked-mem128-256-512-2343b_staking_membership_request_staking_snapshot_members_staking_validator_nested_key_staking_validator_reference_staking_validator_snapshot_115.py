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

def pack(vals):
    return sum((v & 0xFFFF) << (16 * i) for i, v in enumerate(vals))

SRCW = [(i * 40503 + 12345) & 0xFFFF for i in range(32)]
MEMW = [(i * 22468 + 40000) & 0xFFFF for i in range(32)]
OLDW = [0xE000 + i for i in range(32)]

SRCB = [(i * 37 + 200) & 0xFF for i in range(64)]
MEMB = [(i * 53 + 90) & 0xFF for i in range(64)]
OLDB = [(0xE0 + i) & 0xFF for i in range(64)]

def packb(vals):
    return sum((v & 0xFF) << (8 * i) for i, v in enumerate(vals))

def exp_b(mask, n, zeroing):
    return packb([max(0, SRCB[i] - MEMB[i]) if (mask >> i) & 1 else (0 if zeroing else OLDB[i]) for i in range(n)])

def exp_w(mask, n, zeroing):
    return pack([max(0, SRCW[i] - MEMW[i]) if (mask >> i) & 1 else (0 if zeroing else OLDW[i]) for i in range(n)])

class DestAbove15MaskedVpsubus128256512Mem(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x6D, 0x02, 0xD8, 0x08], "vpsubusb", 17, ("m", 0, None, 1, 0, False), 16, 2370, 6),
                    ([0x62, 0xE1, 0x6D, 0x02, 0xD9, 0x08], "vpsubusw", 17, ("m", 0, None, 1, 0, False), 16, 2306, 6),
                    ([0x62, 0xE1, 0x6D, 0x22, 0xD8, 0x08], "vpsubusb", 17, ("m", 0, None, 1, 0, False), 32, 2386, 6),
                    ([0x62, 0x21, 0x2D, 0xA3, 0xD9, 0x4C, 0x81, 0x01], "vpsubusw", 25, ("m", 1, 8, 4, 32, False), 32, 3355, 8),
                    ([0x62, 0x61, 0x2D, 0x87, 0xD8, 0x48, 0xFF], "vpsubusb", 25, ("m", 0, None, 1, -16, False), 16, 3407, 7),
                    ([0x62, 0x61, 0x6D, 0x4F, 0xD9, 0x48, 0x01], "vpsubusw", 25, ("m", 0, None, 1, 64, False), 64, 295, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x6D, 0x22, 0xD8, 0x08]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (2, 0xED), (2, 0x6C),
                                 (2, 0x69), (2, 0x6E), (3, 0x32), (3, 0x20), (3, 0x62),
                                 (4, 0xDA), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, k={2: 0xA5A5}, zmm={17: packb(OLDB), 18: packb(SRCB)},
                            mem={0: (16, packb(MEMB))})
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0x02, 0xD8, 0x08]))
                self.assertEqual(m.zmm[17], exp_b(0xA5A5, 16, False))
                self.assertEqual(m.xmm[17], m.zmm[17])
                m = machine(mod, k={2: 0xA5A5A5A5}, zmm={17: packb(OLDB), 18: packb(SRCB)},
                            mem={0: (32, packb(MEMB))})
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0x22, 0xD8, 0x08]))
                self.assertEqual(m.zmm[17], exp_b(0xA5A5A5A5, 32, False))
                m = machine(mod, k={2: 0xA5A5A5A5A5A5A5A5}, zmm={17: packb(OLDB), 18: packb(SRCB)},
                            mem={64: (64, packb(MEMB))})
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0xC2, 0xD8, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], exp_b(0xA5A5A5A5A5A5A5A5, 64, True))
                m = machine(mod, k={3: 0xA5A5}, regs={1: 0, 8: 0},
                            zmm={25: pack(OLDW), 26: pack(SRCW)},
                            mem={32: (32, pack(MEMW))})
                m.step(dec(mod, [0x62, 0x21, 0x2D, 0xA3, 0xD9, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], exp_w(0xA5A5, 16, True))
                m = machine(mod, k={7: 0xA5A5}, regs={0: 16}, zmm={25: packb(OLDB), 26: packb(SRCB)},
                            mem={0: (16, packb(MEMB))})
                m.step(dec(mod, [0x62, 0x61, 0x2D, 0x87, 0xD8, 0x48, 0xFF]))
                self.assertEqual(m.zmm[25], exp_b(0xA5A5, 16, True))
                m = machine(mod, k={7: 0xA5A5A5A5}, zmm={25: pack(OLDW), 2: pack(SRCW)},
                            mem={64: (64, pack(MEMW))})
                m.step(dec(mod, [0x62, 0x61, 0x6D, 0x4F, 0xD9, 0x48, 0x01]))
                self.assertEqual(m.zmm[25], exp_w(0xA5A5A5A5, 32, False))
                self.assertEqual(m.xmm[25], m.zmm[25] & ((1 << 128) - 1))

if __name__ == "__main__":
    unittest.main()
