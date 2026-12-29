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

def fbits(x): return struct.unpack("<I", struct.pack("<f", x))[0]
def packf(vals): return sum(fbits(v) << (32 * i) for i, v in enumerate(vals))

SRC1 = [i * 1.5 - 3.0 for i in range(16)]
MEM = [0.25 * i + 1.0 for i in range(16)]
OLD = [100.0 + i for i in range(16)]

def model(kind, mask, lanes, zero):
    out = []
    for i in range(lanes):
        if (mask >> i) & 1:
            out.append(SRC1[i] / MEM[i] if kind == 0 else (SRC1[i] if SRC1[i] > MEM[i] else MEM[i]) if kind == 1 else (SRC1[i] if SRC1[i] < MEM[i] else MEM[i]))
        elif zero:
            out.append(0.0)
        else:
            out.append(OLD[i])
    return packf(out)

class MaskedMemDestAbove15VdivpsVmaxpsVminps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x6C, 0x02, 0x5E, 0x48, 0x04], "vdivps", 17, ("m", 0, None, 1, 64, False), 16, 4610, 7),
                    ([0x62, 0x21, 0x2C, 0xA3, 0x5F, 0x4C, 0x81, 0x02], "vmaxps", 25, ("m", 1, 8, 4, 64, False), 32, 6747, 8),
                    ([0x62, 0x61, 0x0C, 0xC7, 0x5D, 0x38], "vminps", 31, ("m", 0, None, 1, 0, False), 64, 7855, 6),
                    ([0x62, 0xE1, 0x7C, 0x09, 0x5E, 0x00], "vdivps", 16, ("m", 0, None, 1, 0, False), 16, 1, 6),
                    ([0x62, 0xE1, 0x74, 0x22, 0x5F, 0x48, 0x01], "vmaxps", 17, ("m", 0, None, 1, 32, False), 32, 4434, 7),
                    ([0x62, 0xE1, 0x6C, 0x42, 0x5D, 0x48, 0x01], "vminps", 17, ("m", 0, None, 1, 64, False), 64, 4770, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x6C, 0x02, 0x5E, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE3),
                                 (2, 0xEC), (2, 0x6D), (2, 0x6E), (2, 0x6F), (2, 0x68),
                                 (3, 0x00), (3, 0x12), (3, 0x62),
                                 (4, 0x58), (4, 0x54), (4, 0x5C),
                                 (5, 0xC8), (5, 0xF8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vdivps xmm17{k2=5}, xmm18, [rax+64] merging, upper zeroed
                m = machine(mod, zmm={17: packf(OLD[:4]) | (0xFF << 200), 18: packf(SRC1[:4])}, k={2: 5}, mem={64: (16, packf(MEM[:4]))})
                m.step(dec(mod, [0x62, 0xE1, 0x6C, 0x02, 0x5E, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(0, 5, 4, False))
                self.assertEqual(m.xmm[17], model(0, 5, 4, False))
                # vmaxps ymm25{k3=0x5A}{z}, ymm26, [rcx+r8*4+64] zeroing via SIB
                m = machine(mod, zmm={25: packf(OLD[:8]), 26: packf(SRC1[:8])}, k={3: 0x5A}, regs={1: 0, 8: 0}, mem={64: (32, packf(MEM[:8]))})
                m.step(dec(mod, [0x62, 0x21, 0x2C, 0xA3, 0x5F, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], model(1, 0x5A, 8, True))
                # vminps zmm31{k7=0x8001}{z}, zmm30, [rax] zeroing
                m = machine(mod, zmm={31: packf(OLD), 30: packf(SRC1)}, k={7: 0x8001}, mem={0: (64, packf(MEM))})
                m.step(dec(mod, [0x62, 0x61, 0x0C, 0xC7, 0x5D, 0x38]))
                self.assertEqual(m.zmm[31], model(2, 0x8001, 16, True))
                # vminps zmm17{k2=0xA5A5}, zmm18, [rax+64] merging (mask via k2 low bits set below)
                m = machine(mod, zmm={17: packf(OLD), 18: packf(SRC1)}, k={2: 0xA5A5}, mem={64: (64, packf(MEM))})
                m.step(dec(mod, [0x62, 0xE1, 0x6C, 0x42, 0x5D, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(2, 0xA5A5, 16, False))
                # vmaxps ymm17{k2=0xA5}, ymm17, [rax+32] merging, src1 == dest
                m = machine(mod, zmm={17: packf(SRC1[:8])}, k={2: 0xA5}, mem={32: (32, packf(MEM[:8]))})
                m.step(dec(mod, [0x62, 0xE1, 0x74, 0x22, 0x5F, 0x48, 0x01]))
                want = packf([(SRC1[i] if SRC1[i] > MEM[i] else MEM[i]) if (0xA5 >> i) & 1 else SRC1[i] for i in range(8)])
                self.assertEqual(m.zmm[17], want)
                # vdivps xmm16{k1=0xF}, xmm0, [rax] merging, src1 below 16
                m = machine(mod, zmm={16: packf(OLD[:4]), 0: packf(SRC1[:4])}, k={1: 0xF}, mem={0: (16, packf(MEM[:4]))})
                m.step(dec(mod, [0x62, 0xE1, 0x7C, 0x09, 0x5E, 0x00]))
                self.assertEqual(m.zmm[16], model(0, 0xF, 4, False))
                # vmaxps/vminps: second source wins on NaN or equal signed zeros (bitwise)
                abits = [0x7FC00001, 0x00000000, 0x80000000, 0x40000000, 0, 0, 0, 0]
                bbits = [0x3F800000, 0x80000000, 0x00000000, 0x7FC00002, 0, 0, 0, 0]
                araw = sum(v << (32 * i) for i, v in enumerate(abits))
                braw = sum(v << (32 * i) for i, v in enumerate(bbits))
                m = machine(mod, zmm={17: araw}, k={2: 0xF}, mem={32: (32, braw)})
                m.step(dec(mod, [0x62, 0xE1, 0x74, 0x22, 0x5F, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], braw)
                m = machine(mod, zmm={17: packf(OLD), 18: araw}, k={2: 0xF}, mem={64: (64, braw)})
                m.step(dec(mod, [0x62, 0xE1, 0x6C, 0x42, 0x5D, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], braw | (packf(OLD) & ~((1 << 128) - 1)))
                # vdivps by signed zero: inf with xor sign, 0/0 indefinite QNaN
                m = machine(mod, zmm={17: packf(OLD[:4]), 18: packf([1.0, -1.0, 0.0, 1.0])}, k={2: 0xF}, mem={64: (16, packf([0.0, 0.0, 0.0, -0.0]))})
                m.step(dec(mod, [0x62, 0xE1, 0x6C, 0x02, 0x5E, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], 0x7F800000 | 0xFF800000 << 32 | 0xFFC00000 << 64 | 0xFF800000 << 96)
if __name__ == "__main__":
    unittest.main()
