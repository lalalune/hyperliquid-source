import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
MODULES = [staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115]
MN = "vpermilps"; OPC = 4; P1 = 125; LANES = 16; BITS = 32
class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")
def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)
def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m
def enc(d, s, k, z, imm):
    p0 = (0 if d & 8 else 0x80) | (0 if s & 16 else 0x40) | (0 if s & 8 else 0x20) | 3
    return [0x62, p0, P1, (z << 7) | 0x48 | k, OPC, 0xC0 | ((d & 7) << 3) | (s & 7), imm]
MASKV = (1 << BITS) - 1
SRC = [((i + 1) * 0x1111111111111111 + i) & MASKV for i in range(LANES)]
OLD = [((i + 3) * 0x0101010101010101) & MASKV for i in range(LANES)]
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & MASKV) << (BITS * i)
    return out
def model(src, imm, old, mask, z):
    per = 128 // BITS; out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            if MN == "vpermilps": sel = (imm >> (2 * (lane % 4))) & 3
            else: sel = (imm >> (lane % 2)) & 1
            out.append(src[(lane // per) * per + sel])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 227, 125, 74, 4, 204, 27], 17, 4, 434), ([98, 227, 125, 202, 4, 204, 27], 17, 4, 442), ([98, 3, 125, 207, 4, 255, 228], 31, 31, 3663), ([98, 227, 125, 73, 4, 192, 0], 16, 0, 1), ([98, 131, 125, 74, 4, 207, 255], 17, 31, 4082), ([98, 35, 125, 75, 4, 192, 85], 24, 16, 1363), ([98, 67, 125, 205, 4, 201, 170], 25, 9, 2733), ([98, 163, 125, 78, 4, 225, 99], 20, 17, 1590), ([98, 3, 125, 76, 4, 244, 1], 30, 28, 20), ([98, 195, 125, 203, 4, 208, 2], 18, 8, 43)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), (MN, ("x", a), ("x", b), 64, cc, 7))
                base = enc(17, 4, 2, 0, 0x1B)
                bad = []
                for idx, val in [(1, base[1] | 0x10), (1, (base[1] & ~3) | 1), (1, base[1] & ~3), (1, base[1] | 8), (1, base[1] | 4), (2, P1 ^ 0x80), (2, P1 & ~0x04), (2, (P1 & ~3) | 0), (2, (P1 & ~3) | 2), (2, P1 & ~0x78), (2, P1 ^ 0x08), (3, base[3] & ~0x60), (3, (base[3] & ~0x60) | 0x20), (3, (base[3] & ~0x60) | 0x60), (3, base[3] | 0x10), (3, base[3] & ~8), (3, base[3] & ~7), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        full = (1 << LANES) - 1
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0x00, 0x1B, 0xE4, 0xFF, 0x55, 0xAA, 0x01, 0x02, 0x03, 0x63]:
                    for mask in [0, full, full & 0xAAAA, full & 0x5555, 1 | (1 << (LANES - 1)), full & 0x0FF0]:
                        for z in [0, 1]:
                            m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(SRC)})
                            m.step(dec(mod, enc(17, 4, 2, z, imm)))
                            exp = model(SRC, imm, OLD, mask, z)
                            self.assertEqual(m.zmm[17], exp, (hex(imm), hex(mask), z))
                            self.assertEqual(m.xmm[17], exp & ((1 << 128) - 1))
                # dest 31, source above 15, aliasing dest == source
                m = machine(mod, k={7: full & 0xF0F0}, zmm={31: pack(SRC)})
                m.step(dec(mod, enc(31, 31, 7, 1, 0x1B)))
                self.assertEqual(m.zmm[31], model(SRC, 0x1B, SRC, full & 0xF0F0, 1))
                m = machine(mod, k={1: full}, zmm={16: pack(OLD), 0: pack(SRC)})
                m.step(dec(mod, enc(16, 0, 1, 0, 0xE4)))
                self.assertEqual(m.zmm[16], model(SRC, 0xE4, OLD, full, 0))
if __name__ == "__main__": unittest.main()
