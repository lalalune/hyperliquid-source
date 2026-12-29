import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
MODULES = [staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115]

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

def packq(vals): return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i) for i, v in enumerate(vals))
def packb(vals): return sum((v & 0xFF) << (8 * i) for i, v in enumerate(vals))
M52 = (1 << 52) - 1
def madd(old, a, b): return (old + (((a & M52) * (b & M52)) & M52)) & 0xFFFFFFFFFFFFFFFF
def mshift(count, data):
    c = count & 63
    return ((data >> c) | (data << ((64 - c) & 63))) & 0xFF
def affine(x, matrix, imm):
    out = 0
    for bit in range(8):
        row = matrix >> (8 * (7 - bit)) & 0xFF
        out |= ((bin(row & x).count("1") & 1) ^ (imm >> bit & 1)) << bit
    return out

class MaskedMemDestAbove15Madd52MultishiftAffine(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xED, 0x42, 0xB4, 0x48, 0x01], "vpmadd52luq", 17, ("m", 0, None, 1, 64, False), 64, 4642, 7),
                    ([0x62, 0x22, 0xAD, 0xA3, 0x83, 0x4C, 0x81, 0x01], "vpmultishiftqb", 25, ("m", 1, 8, 4, 32, False), 32, 6747, 8),
                    ([0x62, 0x63, 0x8D, 0x87, 0xCE, 0x38, 0x6B], "vgf2p8affineqb", 31, ("m", 0, None, 1, 0, False), 16, 884367, 7),
                    ([0x62, 0xE2, 0xF5, 0x01, 0xB4, 0x00], "vpmadd52luq", 16, ("m", 0, None, 1, 0, False), 16, 4353, 6),
                    ([0x62, 0xE2, 0x85, 0x42, 0x83, 0x48, 0x01], "vpmultishiftqb", 17, ("m", 0, None, 1, 64, False), 64, 8034, 7),
                    ([0x62, 0xE3, 0xED, 0xA2, 0xCE, 0x48, 0x01, 0x1B], "vgf2p8affineqb", 17, ("m", 0, None, 1, 32, False), 32, 225946, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0xED, 0x42, 0xB4, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (1, 0xE0),
                                 (2, 0x6D), (2, 0xEC), (2, 0xEE), (2, 0xEF), (2, 0xE9),
                                 (3, 0x40), (3, 0x52), (3, 0x62),
                                 (4, 0xB5), (4, 0xCE), (4, 0x00),
                                 (5, 0xC8), (5, 0xF8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                b = list(base); b[1] = 0xE3; b[4] = 0x83; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpmadd52luq zmm17{k2=0xA5}, zmm18, [rax+64] merging accumulator
                old = [100, 0x79690975FBDE15B0, 7, 0xFFFFFFFFFFFFFFFF, 5, 6, 7, 8]
                src = [3, 0x2A337357AE2CC59B, 9, 0xFFFFFFFFFFFFFFFF, 11, 12, 13, 14]
                mem = [5, 0x2FEF107A27529AD0, 15, 0xFFFFFFFFFFFFFFFF, 17, 18, 19, 20]
                m = machine(mod, zmm={17: packq(old), 18: packq(src)}, k={2: 0xA5},
                            mem={64: (64, packq(mem))})
                m.step(dec(mod, [0x62, 0xE2, 0xED, 0x42, 0xB4, 0x48, 0x01]))
                exp = [madd(old[i], src[i], mem[i]) if 0xA5 >> i & 1 else old[i] for i in range(8)]
                self.assertEqual(exp[0], 115)
                self.assertEqual(m.zmm[17], packq(exp))
                self.assertEqual(m.xmm[17], packq(exp) & ((1 << 128) - 1))
                # vpmultishiftqb ymm25{k3}{{z}}, ymm26, [rcx+r8*4+32] zeroing via SIB
                counts = [0, 1, 8, 17, 59, 63, 64, 187, 255, 7, 56, 32] + [3] * 20
                data = [0x0123456789ABCDEF, 0xFEDCBA9876543210, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555]
                oldb = [0xA0 + i for i in range(32)]
                mask = 0xA5A5A5A5
                m = machine(mod, zmm={25: packb(oldb), 26: packb(counts)}, k={3: mask},
                            regs={1: 0, 8: 0}, mem={32: (32, packq(data))})
                m.step(dec(mod, [0x62, 0x22, 0xAD, 0xA3, 0x83, 0x4C, 0x81, 0x01]))
                expb = [mshift(counts[i], data[i // 8]) if mask >> i & 1 else 0 for i in range(32)]
                self.assertEqual(m.zmm[25], packb(expb))
                # vgf2p8affineqb xmm31{k7}{{z}}, xmm30, [rax], 0x6b zeroing
                xs = [0x0B, 0x30, 0x55, 0x7A, 0x9F, 0xC4, 0xE9, 0x0E, 1, 3, 0x80, 0xFF, 0x5A, 0xA5, 0x12, 0x34]
                mats = [0x8040201008040201, 0x0123456789ABCDEF]
                m = machine(mod, zmm={31: packb([0xC0 + i for i in range(16)]), 30: packb(xs)},
                            k={7: 0xA5A5}, mem={0: (16, packq(mats))})
                m.step(dec(mod, [0x62, 0x63, 0x8D, 0x87, 0xCE, 0x38, 0x6B]))
                expb = [affine(xs[i], mats[i // 8], 0x6B) if 0xA5A5 >> i & 1 else 0 for i in range(16)]
                self.assertEqual(affine(0x0B, mats[0], 0), 0xD0)
                self.assertEqual(m.zmm[31], packb(expb))
                # vpmadd52luq xmm16{k1=1}, xmm17, [rax] merging, above width zeroed
                m = machine(mod, zmm={16: packq([1000, 2000]) | (0xFF << 200), 17: packq([7, 8])},
                            k={1: 1}, mem={0: (16, packq([6, 9]))})
                m.step(dec(mod, [0x62, 0xE2, 0xF5, 0x01, 0xB4, 0x00]))
                self.assertEqual(m.zmm[16], packq([1042, 2000]))
                # vpmultishiftqb zmm17{k2}, zmm31, [rax+64] merging
                counts = [(i * 37 + 5) & 0xFF for i in range(64)]
                data = [0x0123456789ABCDEF * (i + 1) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
                oldb = [0x40 + (i & 0x3F) for i in range(64)]
                mask = 0xA5A5A5A5A5A5A5A5
                m = machine(mod, zmm={17: packb(oldb), 31: packb(counts)}, k={2: mask},
                            mem={64: (64, packq(data))})
                m.step(dec(mod, [0x62, 0xE2, 0x85, 0x42, 0x83, 0x48, 0x01]))
                expb = [mshift(counts[i], data[i // 8]) if mask >> i & 1 else oldb[i] for i in range(64)]
                self.assertEqual(m.zmm[17], packb(expb))
                # vgf2p8affineqb ymm17{k2}{{z}}, ymm18, [rax+32], 0x1b zeroing
                xs = [(i * 29 + 7) & 0xFF for i in range(32)]
                mats = [0x8040201008040201, 0xFEDCBA9876543210, 0xAAAAAAAAAAAAAAAA, 0x1234567890ABCDEF]
                mask = 0x5A5A5A5A
                m = machine(mod, zmm={17: packb([0x90 + i for i in range(32)]), 18: packb(xs)},
                            k={2: mask}, mem={32: (32, packq(mats))})
                m.step(dec(mod, [0x62, 0xE3, 0xED, 0xA2, 0xCE, 0x48, 0x01, 0x1B]))
                expb = [affine(xs[i], mats[i // 8], 0x1B) if mask >> i & 1 else 0 for i in range(32)]
                self.assertEqual(m.zmm[17], packb(expb))
if __name__ == "__main__":
    unittest.main()
