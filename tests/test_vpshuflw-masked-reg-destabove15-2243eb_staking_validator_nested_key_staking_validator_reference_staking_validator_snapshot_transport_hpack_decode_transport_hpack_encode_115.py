import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
MODULES = [staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, k=None, mem=None, regs=None, xmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (xmm or {}).items(): m.xmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def pack(vals):
    out = 0
    for i, v in enumerate(vals):
        out |= (v & 0xFFFF) << (16 * i)
    return out

def model(src, old, mask, z, imm):
    out = []
    for i in range(8):
        if mask >> i & 1:
            j = (imm >> (2 * i) & 3) if i < 4 else i
            out.append(src[j] & 0xFFFF)
        elif z:
            out.append(0)
        else:
            out.append(old[i] & 0xFFFF)
    return pack(out)

class MaskedRegDestAbove15VpshuflwImm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x7F, 0x0A, 0x70, 0xCC, 0x1B], 17, ("x", 4), 2 | 0x1B << 8, 7),
                    ([0x62, 0x21, 0x7F, 0x0F, 0x70, 0xFB, 0xE4], 31, ("x", 19), 7 | 0xE4 << 8, 7),
                    ([0x62, 0xE1, 0x7F, 0x09, 0x70, 0xC0, 0x00], 16, ("x", 0), 1, 7),
                    ([0x62, 0xE1, 0x7F, 0x8A, 0x70, 0xCC, 0x1B], 17, ("x", 4), 2 | 1 << 3 | 0x1B << 8, 7),
                    ([0x62, 0x01, 0x7F, 0x0B, 0x70, 0xC7, 0xFF], 24, ("x", 31), 3 | 0xFF << 8, 7),
                    ([0x62, 0x41, 0x7F, 0x8D, 0x70, 0xC8, 0x1B], 25, ("x", 8), 5 | 1 << 3 | 0x1B << 8, 7),
                    ([0x62, 0xA1, 0x7F, 0x0E, 0x70, 0xE0, 0xE4], 20, ("x", 16), 6 | 0xE4 << 8, 7),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpshuflw", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE1, 0x7F, 0x0A, 0x70, 0xCC, 0x1B]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE0), (1, 0xE2), (1, 0xE9),
                                 (2, 0xFF), (2, 0x6F), (2, 0x7B), (2, 0x7C), (2, 0x7D), (2, 0x7E),
                                 (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x02), (3, 0x08), (3, 0x88),
                                 (4, 0x71), (4, 0x00), (4, 0xFF),
                                 (5, 0x4C), (5, 0x0C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                src = [100, 101, 102, 103, 104, 105, 106, 107]
                old = [200, 201, 202, 203, 204, 205, 206, 207]
                for mask in range(256):
                    m = machine(mod, k={2: mask},
                                xmm={17: pack(old), 4: pack(src)})
                    m.step(dec(mod, [0x62, 0xE1, 0x7F, 0x0A, 0x70, 0xCC, 0x1B]))
                    self.assertEqual(m.xmm[17], model(src, old, mask, 0, 0x1B), mask)
                    m = machine(mod, k={2: mask},
                                xmm={17: pack(old), 4: pack(src)})
                    m.step(dec(mod, [0x62, 0xE1, 0x7F, 0x8A, 0x70, 0xCC, 0x1B]))
                    self.assertEqual(m.xmm[17], model(src, old, mask, 1, 0x1B), mask)
                # imm 0xe4 identity low selector + high copy, dest xmm31 src xmm19
                m = machine(mod, k={7: 0xFF}, xmm={31: pack(old), 19: pack(src)})
                m.step(dec(mod, [0x62, 0x21, 0x7F, 0x0F, 0x70, 0xFB, 0xE4]))
                self.assertEqual(m.xmm[31], pack(src))
                # dest aliases source xmm17, imm 0x1b
                m = machine(mod, k={2: 0xFF}, xmm={17: pack(src)})
                m.step(dec(mod, [0x62, 0xA1, 0x7F, 0x0A, 0x70, 0xC9, 0x1B]))
                self.assertEqual(m.xmm[17], model(src, src, 0xFF, 0, 0x1B))
                # src xmm31 / dest xmm24 imm 0xff, and zeroing xmm25 src xmm8
                m = machine(mod, k={3: 0xA5}, xmm={24: pack(old), 31: pack(src)})
                m.step(dec(mod, [0x62, 0x01, 0x7F, 0x0B, 0x70, 0xC7, 0xFF]))
                self.assertEqual(m.xmm[24], model(src, old, 0xA5, 0, 0xFF))
                m = machine(mod, k={5: 0x5A}, xmm={25: pack(old), 8: pack(src)})
                m.step(dec(mod, [0x62, 0x41, 0x7F, 0x8D, 0x70, 0xC8, 0x1B]))
                self.assertEqual(m.xmm[25], model(src, old, 0x5A, 1, 0x1B))
if __name__ == "__main__":
    unittest.main()
