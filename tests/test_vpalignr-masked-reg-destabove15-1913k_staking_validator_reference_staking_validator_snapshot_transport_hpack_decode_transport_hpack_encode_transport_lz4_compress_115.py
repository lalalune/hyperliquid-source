import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
MODULES = [staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115]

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
        out |= (v & 0xFF) << (8 * i)
    return out

def model(src1, src2, old, mask, z, imm):
    concat = src2 + src1
    out = []
    for i in range(16):
        if mask >> i & 1:
            out.append(concat[imm + i] if imm + i < 32 else 0)
        elif z:
            out.append(0)
        else:
            out.append(old[i])
    return pack(out)

class MaskedRegDestAbove15Vpalignr(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0x65, 0x0A, 0x0F, 0xCC, 5], 17, ("x", 4), 3 | 2 << 5 | 5 << 9, 7),
                    ([0x62, 0x23, 0x7D, 0x0F, 0x0F, 0xFB, 0], 31, ("x", 19), 0 | 7 << 5, 7),
                    ([0x62, 0xE3, 0x05, 0x09, 0x0F, 0xC0, 16], 16, ("x", 0), 15 | 1 << 5 | 16 << 9, 7),
                    ([0x62, 0xE3, 0x65, 0x8A, 0x0F, 0xCC, 255], 17, ("x", 4), 3 | 2 << 5 | 1 << 8 | 255 << 9, 7),
                    ([0x62, 0x03, 0x75, 0x03, 0x0F, 0xC7, 31], 24, ("x", 31), 17 | 3 << 5 | 31 << 9, 7),
                    ([0x62, 0x43, 0x05, 0x85, 0x0F, 0xC8, 32], 25, ("x", 8), 31 | 5 << 5 | 1 << 8 | 32 << 9, 7),
                    ([0x62, 0xA3, 0x7D, 0x06, 0x0F, 0xE0, 7], 20, ("x", 16), 16 | 6 << 5 | 7 << 9, 7),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpalignr", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE3, 0x65, 0x0A, 0x0F, 0xCC, 5]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE7), (1, 0xEB),
                                 (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67),
                                 (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (3, 0x88),
                                 (4, 0x0E), (4, 0x0C), (4, 0x26),
                                 (5, 0x4C), (5, 0x0C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                src1 = list(range(100, 116))
                src2 = list(range(16))
                old = list(range(200, 216))
                for imm in [0, 5, 16, 31, 32, 255]:
                    raw = [0x62, 0xE3, 0x65, 0x0A, 0x0F, 0xCC, imm]
                    m = machine(mod, k={2: 0xFFFF},
                                xmm={17: pack(old), 3: pack(src1), 4: pack(src2)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.xmm[17], model(src1, src2, old, 0xFFFF, 0, imm), imm)
                for mask in [0, 1, 2, 3, 7, 0xF, 0xFF, 0xF7F7, 0xFFFF, 0xAAAA]:
                    m = machine(mod, k={2: mask},
                                xmm={17: pack(old), 3: pack(src1), 4: pack(src2)})
                    m.step(dec(mod, [0x62, 0xE3, 0x65, 0x0A, 0x0F, 0xCC, 5]))
                    self.assertEqual(m.xmm[17], model(src1, src2, old, mask, 0, 5), mask)
                    m = machine(mod, k={2: mask},
                                xmm={17: pack(old), 3: pack(src1), 4: pack(src2)})
                    m.step(dec(mod, [0x62, 0xE3, 0x65, 0x8A, 0x0F, 0xCC, 5]))
                    self.assertEqual(m.xmm[17], model(src1, src2, old, mask, 1, 5), mask)
                # dest aliases src2 (xmm17) and src1 (xmm17)
                m = machine(mod, k={2: 0xFFFF}, xmm={17: pack(src2), 3: pack(src1)})
                m.step(dec(mod, [0x62, 0xA3, 0x65, 0x0A, 0x0F, 0xC9, 5]))
                self.assertEqual(m.xmm[17], model(src1, src2, src2, 0xFFFF, 0, 5))
                m = machine(mod, k={2: 0x0FF0}, xmm={17: pack(src1), 4: pack(src2)})
                m.step(dec(mod, [0x62, 0xE3, 0x75, 0x02, 0x0F, 0xCC, 7]))
                self.assertEqual(m.xmm[17], model(src1, src2, src1, 0x0FF0, 0, 7))
                # src1 xmm31 / dest xmm25 zeroing endpoint, imm32 zeroes lanes
                m = machine(mod, k={5: 0xFFFF}, xmm={25: pack(old), 31: pack(src1), 8: pack(src2)})
                m.step(dec(mod, [0x62, 0x43, 0x05, 0x85, 0x0F, 0xC8, 32]))
                self.assertEqual(m.xmm[25], model(src1, src2, old, 0xFFFF, 1, 32))
if __name__ == "__main__":
    unittest.main()
