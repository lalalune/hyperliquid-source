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

def pack(vals): return sum(v << (64 * i) for i, v in enumerate(vals))
LO = [0x1000000000000000 * (i + 1) + 0x11111111 for i in range(8)]
MEM = [0x8000000000000000 + 0x1000000000000000 * i + 0x22222222 for i in range(8)]
IDX = [0, 15, 8, 7, 3, 12, 5, 10, 1, 14, 2, 13, 4, 11, 6, 9]
IDXP = [((IDX[2 * i + 1] | 0xFFFFFFF0) << 32) | (IDX[2 * i] | 0xFFFFFFF0) for i in range(8)]
def model(kind, mask, width, zero):
    elem = (4, 8, 4)[kind]; ebits = 8 * elem; emask = (1 << ebits) - 1
    lanes = width // elem; out = 0
    table = ((pack(MEM) & ((1 << (8 * width)) - 1)) << (8 * width)) | (pack(LO) & ((1 << (8 * width)) - 1))
    for i in range(lanes):
        sh = ebits * i
        if (mask >> i) & 1:
            v = table >> (ebits * ((pack(IDXP) >> sh & emask) & (2 * lanes - 1))) & emask
        elif zero: v = 0
        else: v = pack(LO) >> sh & emask
        out |= v << sh
    return out

class MaskedMemDestAbove15Vpermt2dVpermt2qVpermt2ps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x55, 0x4A, 0x7E, 0x48, 0x01], "vpermt2d", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 5 << 8, 7),
                    ([0x62, 0x22, 0xAD, 0xA3, 0x7E, 0x4C, 0x81, 0x02], "vpermt2q", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 64 | 26 << 8, 8),
                    ([0x62, 0x62, 0x0D, 0x87, 0x7F, 0x38], "vpermt2ps", 31, ("m", 0, None, 1, 0, False), 16, 7 | 8 | 128 | 30 << 8, 6),
                    ([0x62, 0xE2, 0x55, 0x09, 0x7E, 0x00], "vpermt2d", 16, ("m", 0, None, 1, 0, False), 16, 1 | 5 << 8, 6),
                    ([0x62, 0xE2, 0xD5, 0x4A, 0x7E, 0x48, 0x01], "vpermt2q", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 64 | 5 << 8, 7),
                    ([0x62, 0xE2, 0x55, 0x2A, 0x7F, 0x48, 0x01], "vpermt2ps", 17, ("m", 0, None, 1, 32, False), 32, 2 | 16 | 128 | 5 << 8, 7),
                    ([0x62, 0xE2, 0x55, 0x2A, 0x7E, 0x48, 0x01], "vpermt2d", 17, ("m", 0, None, 1, 32, False), 32, 2 | 16 | 5 << 8, 7),
                    ([0x62, 0xE2, 0x55, 0x4A, 0x7F, 0x48, 0x01], "vpermt2ps", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 128 | 5 << 8, 7),
                    ([0x62, 0xE2, 0xD5, 0x0A, 0x7E, 0x48, 0x01], "vpermt2q", 17, ("m", 0, None, 1, 16, False), 16, 2 | 64 | 5 << 8, 7),
                    ([0x62, 0x22, 0x2D, 0xA3, 0x7F, 0x4C, 0x81, 0x02], "vpermt2ps", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 128 | 26 << 8, 8),
                    ([0x62, 0x62, 0x0D, 0x87, 0x7E, 0x38], "vpermt2d", 31, ("m", 0, None, 1, 0, False), 16, 7 | 8 | 30 << 8, 6),
                    ([0x62, 0xE2, 0xD5, 0x09, 0x7E, 0x00], "vpermt2q", 16, ("m", 0, None, 1, 0, False), 16, 1 | 64 | 5 << 8, 6),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x55, 0x4A, 0x7E, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (1, 0xE0),
                                 (2, 0x54), (2, 0x56), (2, 0x57), (2, 0x51),
                                 (3, 0x48), (3, 0x5A), (3, 0x6A),
                                 (4, 0x7D), (4, 0x76), (4, 0x7C), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x62, 0xE2, 0xD5, 0x4A, 0x7F, 0x48, 0x01])
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, zmm={17: pack(LO), 5: pack(IDXP)}, k={2: 0xA5A5}, mem={64: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0xE2, 0x55, 0x4A, 0x7E, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(0, 0xA5A5, 64, False))
                m = machine(mod, zmm={25: pack(LO), 26: pack(IDXP)}, k={3: 0x5},
                            regs={1: 0, 8: 0}, mem={64: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0x22, 0xAD, 0xA3, 0x7E, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], model(1, 0x5, 32, True))
                m = machine(mod, zmm={31: pack(LO), 30: pack(IDXP)}, k={7: 0xA}, mem={0: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0x62, 0x0D, 0x87, 0x7F, 0x38]))
                self.assertEqual(m.zmm[31], model(2, 0xA, 16, True))
                m = machine(mod, zmm={16: pack(LO), 5: pack(IDXP)}, k={1: 0xA}, mem={0: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xE2, 0x55, 0x09, 0x7E, 0x00]))
                self.assertEqual(m.zmm[16], model(0, 0xA, 16, False))
                self.assertEqual(m.xmm[16], model(0, 0xA, 16, False))
                m = machine(mod, zmm={17: pack(LO), 5: pack(IDXP)}, k={2: 0xA5}, mem={64: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0xE2, 0xD5, 0x4A, 0x7E, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(1, 0xA5, 64, False))
                m = machine(mod, zmm={17: pack(LO), 5: pack(IDXP)}, k={2: 0x5A}, mem={32: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0xE2, 0x55, 0x2A, 0x7F, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(2, 0x5A, 32, False))
                m = machine(mod, zmm={17: pack(LO), 5: pack(IDXP)}, k={2: 0xA5A5}, mem={64: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0xE2, 0x55, 0x4A, 0x7F, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(2, 0xA5A5, 64, False))
                m = machine(mod, zmm={17: pack(LO), 5: pack(IDXP)}, k={2: 0x2}, mem={16: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xE2, 0xD5, 0x0A, 0x7E, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(1, 0x2, 16, False))
if __name__ == "__main__":
    unittest.main()
