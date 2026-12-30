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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

def rol(v, rot):
    rot &= 31
    return ((v << rot) | (v >> ((32 - rot) & 31))) & 0xFFFFFFFF if rot else v & 0xFFFFFFFF

def model(src, old, mask, z, imm):
    out = []
    for i in range(4):
        if mask >> i & 1: out.append(rol(src[i], imm))
        elif z: out.append(0)
        else: out.append(old[i] & 0xFFFFFFFF)
    return pack(out)

class MaskedRegDestAbove15VproldImm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF1, 0x75, 0x02, 0x72, 0xCC, 0x05], 17, ("x", 4), 5 | 2 << 8, 7),
                    ([0x62, 0xB1, 0x05, 0x87, 0x72, 0xCB, 0x1F], 31, ("x", 19), 31 | 7 << 8 | 1 << 11, 7),
                    ([0x62, 0xF1, 0x7D, 0x01, 0x72, 0xC8, 0x01], 16, ("x", 0), 1 | 1 << 8, 7),
                    ([0x62, 0x91, 0x3D, 0x03, 0x72, 0xCF, 0x11], 24, ("x", 31), 17 | 3 << 8, 7),
                    ([0x62, 0xD1, 0x35, 0x85, 0x72, 0xC8, 0x20], 25, ("x", 8), 32 | 5 << 8 | 1 << 11, 7),
                    ([0x62, 0xB1, 0x5D, 0x06, 0x72, 0xC8, 0x00], 20, ("x", 16), 0 | 6 << 8, 7),
                    ([0x62, 0x61, 0x75, 0x02, 0x72, 0xCC, 0xFF], 17, ("x", 4), 255 | 2 << 8, 7),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vprold", ("x", a), b, 16, cc, size))
                base = [0x62, 0xF1, 0x75, 0x02, 0x72, 0xCC, 0x05]
                bad = []
                for idx, val in [(1, 0xF0), (1, 0xF2), (1, 0xF3), (1, 0xF5),
                                 (2, 0xF5), (2, 0x74), (2, 0x76), (2, 0x77), (2, 0x71),
                                 (3, 0x00), (3, 0x80), (3, 0x12), (3, 0x22), (3, 0x42), (3, 0x62), (3, 0x0A),
                                 (4, 0x73), (4, 0x71),
                                 (5, 0xC4), (5, 0xD4), (5, 0x0C), (5, 0x4C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                src = [0x12345678, 0x80000001, 0x9ABCDEF0, 0x00000002]
                old = [0xA0000001, 0xA0000002, 0xA0000003, 0xA0000004]
                for mask in range(16):
                    m = machine(mod, k={2: mask}, xmm={17: pack(old), 4: pack(src)})
                    m.step(dec(mod, [0x62, 0xF1, 0x75, 0x02, 0x72, 0xCC, 0x05]))
                    self.assertEqual(m.xmm[17], model(src, old, mask, 0, 5), mask)
                    m = machine(mod, k={2: mask}, xmm={17: pack(old), 4: pack(src)})
                    m.step(dec(mod, [0x62, 0xF1, 0x75, 0x82, 0x72, 0xCC, 0x05]))
                    self.assertEqual(m.xmm[17], model(src, old, mask, 1, 5), mask)
                for imm in (0, 1, 31, 32, 255):
                    raw = [0x62, 0xF1, 0x75, 0x02, 0x72, 0xCC, imm]
                    m = machine(mod, k={2: 0xF}, xmm={17: pack(old), 4: pack(src)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.xmm[17], model(src, old, 0xF, 0, imm), imm)
                m = machine(mod, k={2: 0xA}, xmm={17: pack(src)})
                m.step(dec(mod, [0x62, 0xB1, 0x75, 0x02, 0x72, 0xC9, 0x05]))
                self.assertEqual(m.xmm[17], model(src, src, 0xA, 0, 5))
                m = machine(mod, k={5: 0x5}, xmm={25: pack(old), 8: pack(src)})
                m.step(dec(mod, [0x62, 0xD1, 0x35, 0x85, 0x72, 0xC8, 0x20]))
                self.assertEqual(m.xmm[25], model(src, old, 0x5, 1, 32))
if __name__ == "__main__": unittest.main()
