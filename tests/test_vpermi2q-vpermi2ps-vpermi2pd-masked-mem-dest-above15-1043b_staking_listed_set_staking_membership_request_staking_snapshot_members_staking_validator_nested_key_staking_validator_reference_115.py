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
SRC = [0x1000000000000000 * (i + 1) + 0x11111111 for i in range(8)]
MEM = [0x8000000000000000 + 0x1000000000000000 * i + 0x22222222 for i in range(8)]
IDX = [0, 15, 8, 7, 3, 12, 5, 10, 1, 14, 2, 13, 4, 11, 6, 9]
OLD = [((IDX[2 * i + 1] | 0xFFFFFFF0) << 32) | (IDX[2 * i] | 0xFFFFFFF0) for i in range(8)]
def model(kind, mask, width, zero):
    elem = (8, 4, 8)[kind]; ebits = 8 * elem; emask = (1 << ebits) - 1
    lanes = width // elem; out = 0
    table = ((pack(MEM) & ((1 << (8 * width)) - 1)) << (8 * width)) | (pack(SRC) & ((1 << (8 * width)) - 1))
    for i in range(lanes):
        sh = ebits * i
        if (mask >> i) & 1:
            v = table >> (ebits * ((pack(OLD) >> sh & emask) & (2 * lanes - 1))) & emask
        elif zero: v = 0
        else: v = pack(OLD) >> sh & emask
        out |= v << sh
    return out

class MaskedMemDestAbove15Vpermi2qVpermi2psVpermi2pd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xD5, 0x4A, 0x76, 0x48, 0x01], "vpermi2q", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 5 << 8, 7),
                    ([0x62, 0x22, 0x2D, 0xA3, 0x77, 0x4C, 0x81, 0x02], "vpermi2ps", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 64 | 26 << 8, 8),
                    ([0x62, 0x62, 0x8D, 0x87, 0x77, 0x38], "vpermi2pd", 31, ("m", 0, None, 1, 0, False), 16, 7 | 8 | 128 | 30 << 8, 6),
                    ([0x62, 0xE2, 0xD5, 0x09, 0x76, 0x00], "vpermi2q", 16, ("m", 0, None, 1, 0, False), 16, 1 | 5 << 8, 6),
                    ([0x62, 0xE2, 0x55, 0x4A, 0x77, 0x48, 0x01], "vpermi2ps", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 64 | 5 << 8, 7),
                    ([0x62, 0xE2, 0xD5, 0x2A, 0x77, 0x48, 0x01], "vpermi2pd", 17, ("m", 0, None, 1, 32, False), 32, 2 | 16 | 128 | 5 << 8, 7),
                    ([0x62, 0xE2, 0xD5, 0x2A, 0x76, 0x48, 0x01], "vpermi2q", 17, ("m", 0, None, 1, 32, False), 32, 2 | 16 | 5 << 8, 7),
                    ([0x62, 0xE2, 0x55, 0x0A, 0x77, 0x48, 0x01], "vpermi2ps", 17, ("m", 0, None, 1, 16, False), 16, 2 | 64 | 5 << 8, 7),
                    ([0x62, 0xE2, 0xD5, 0x4A, 0x77, 0x48, 0x01], "vpermi2pd", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 128 | 5 << 8, 7),
                    ([0x62, 0x22, 0xAD, 0xA3, 0x77, 0x4C, 0x81, 0x02], "vpermi2pd", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 128 | 26 << 8, 8),
                    ([0x62, 0xE2, 0x55, 0x09, 0x77, 0x00], "vpermi2ps", 16, ("m", 0, None, 1, 0, False), 16, 1 | 64 | 5 << 8, 6),
                    ([0x62, 0x62, 0x8D, 0xC7, 0x76, 0x38], "vpermi2q", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 30 << 8, 6),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0xD5, 0x4A, 0x76, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (1, 0xE0),
                                 (2, 0xD4), (2, 0xD6), (2, 0xD7), (2, 0x55),
                                 (3, 0x48), (3, 0x5A), (3, 0x6A),
                                 (4, 0x75), (4, 0x7E), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpermi2q zmm17{k2=0xA5}, zmm5, [rax+64] merging (dest holds indices)
                m = machine(mod, zmm={17: pack(OLD), 5: pack(SRC)}, k={2: 0xA5}, mem={64: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0xE2, 0xD5, 0x4A, 0x76, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(0, 0xA5, 64, False))
                # vpermi2ps ymm25{k3=0x5A}{z}, ymm26, SIB [rcx+r8*4+64] zeroing
                m = machine(mod, zmm={25: pack(OLD), 26: pack(SRC)}, k={3: 0x5A},
                            regs={1: 0, 8: 0}, mem={64: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0x22, 0x2D, 0xA3, 0x77, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], model(1, 0x5A, 32, True))
                # vpermi2pd xmm31{k7=0x2}{z}, xmm30, [rax] zeroing, upper zeroed
                m = machine(mod, zmm={31: pack(OLD), 30: pack(SRC)}, k={7: 0x2}, mem={0: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0x62, 0x8D, 0x87, 0x77, 0x38]))
                self.assertEqual(m.zmm[31], model(2, 0x2, 16, True))
                # vpermi2q xmm16{k1=0x2}, xmm5, [rax] merging, upper zeroed
                m = machine(mod, zmm={16: pack(OLD), 5: pack(SRC)}, k={1: 0x2}, mem={0: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xE2, 0xD5, 0x09, 0x76, 0x00]))
                self.assertEqual(m.zmm[16], model(0, 0x2, 16, False))
                self.assertEqual(m.xmm[16], model(0, 0x2, 16, False))
                # vpermi2ps zmm17{k2=0xA5A5}, zmm5, [rax+64] merging
                m = machine(mod, zmm={17: pack(OLD), 5: pack(SRC)}, k={2: 0xA5A5}, mem={64: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0xE2, 0x55, 0x4A, 0x77, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(1, 0xA5A5, 64, False))
                # vpermi2pd ymm17{k2=0x5}, ymm5, [rax+32] merging
                m = machine(mod, zmm={17: pack(OLD), 5: pack(SRC)}, k={2: 0x5}, mem={32: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0xE2, 0xD5, 0x2A, 0x77, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(2, 0x5, 32, False))
                # vpermi2pd zmm17{k2=0xA5}, zmm5, [rax+64] merging
                m = machine(mod, zmm={17: pack(OLD), 5: pack(SRC)}, k={2: 0xA5}, mem={64: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0xE2, 0xD5, 0x4A, 0x77, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(2, 0xA5, 64, False))
                # vpermi2ps xmm17{k2=0x5}, xmm5, [rax+16] merging, upper zeroed
                m = machine(mod, zmm={17: pack(OLD), 5: pack(SRC)}, k={2: 0x5}, mem={16: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xE2, 0x55, 0x0A, 0x77, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(1, 0x5, 16, False))
if __name__ == "__main__":
    unittest.main()
