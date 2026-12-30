import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
import transport_peer_json_115  # noqa: E402
MODULES = [staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115, transport_peer_json_115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, k=None, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out

def packb(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out

SRC1 = [0, 1, -1, 127, 128, -128, -129, 32767, -32768, 100, -100, 255, -255, 42, -42, 1000]
SRC2 = [5, -5, 200, -200, 126, -127, 129, -130, 30000, -30000, 0, 127, -128, 64, -64, -1000]
OLD = [i * 7 - 100 for i in range(32)]

def sat(w):
    return max(-128, min(127, w))

def model(s1, s2, old, mask, z):
    out = []
    for half in range(2):
        for i in range(16):
            idx = half * 16 + i
            if mask >> idx & 1:
                src = s1 if i < 8 else s2
                out.append(sat(src[half * 8 + i % 8]))
            elif z:
                out.append(0)
            else:
                out.append(old[idx])
    return packb(out)

class MaskedReg256DestAbove15Vpacksswb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0x65, 0x2A, 0x63, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x21, 0x65, 0xA7, 0x63, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE1, 0x7D, 0x29, 0x63, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE1, 0x65, 0xAA, 0x63, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x81, 0x1D, 0x22, 0x63, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x21, 0x05, 0x2B, 0x63, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x41, 0x3D, 0xAD, 0x63, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA1, 0x05, 0x26, 0x63, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpacksswb", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE1, 0x65, 0x2A, 0x63, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE3), (1, 0xE9), (1, 0xE5), (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0xFF), (4, 0x00), (4, 0x64), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0F0F0F0F, 0xF0F0F0F0, 0x12345678, 0xDEADBEEF, 0xFFFF0000, 0x0000FFFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packb(OLD) | (0xFF << 256), 3: packw(SRC1), 4: packw(SRC2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x65, 0x2A, 0x63, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packb(OLD) | (0xFF << 256), 3: packw(SRC1), 4: packw(SRC2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x65, 0xAA, 0x63, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                # saturation: 128->127, -129->-128, 32767->127, -32768->-128; halves separate
                m = machine(mod, k={2: 0xFFFFFFFF}, ymm={17: packb(OLD), 3: packw(SRC1), 4: packw(SRC2)})
                m.step(dec(mod, [0x62, 0xE1, 0x65, 0x2A, 0x63, 0xCC]))
                got = [(m.zmm[17] >> (8 * i)) & 0xFF for i in range(32)]
                self.assertEqual(got[4], 127); self.assertEqual(got[6], 0x80)
                self.assertEqual(got[7], 127); self.assertEqual(got[16], 0x80)
                self.assertEqual(got[8], 5); self.assertEqual(got[24], 127); self.assertEqual(got[25], 0x80)
                # destination aliasing first source (old bytes = SRC1 packed words)
                oldb = [(packw(SRC1) >> (8 * i)) & 0xFF for i in range(32)]
                oldb = [b - 256 if b >= 128 else b for b in oldb]
                m = machine(mod, k={2: 0xAAAAAAAA}, ymm={17: packw(SRC1), 4: packw(SRC2)})
                m.step(dec(mod, [0x62, 0xE1, 0x75, 0x22, 0x63, 0xCC]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, oldb, 0xAAAAAAAA, 0))
                # destination aliasing second source
                oldb2 = [(packw(SRC2) >> (8 * i)) & 0xFF for i in range(32)]
                oldb2 = [b - 256 if b >= 128 else b for b in oldb2]
                m = machine(mod, k={2: 0x55555555}, ymm={17: packw(SRC2), 3: packw(SRC1)})
                m.step(dec(mod, [0x62, 0xA1, 0x65, 0x2A, 0x63, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, oldb2, 0x55555555, 0))
                m = machine(mod, k={5: 0x80000001}, ymm={25: packb(OLD), 8: packw(SRC1), 9: packw(SRC2)})
                m.step(dec(mod, [0x62, 0x41, 0x3D, 0xAD, 0x63, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC1, SRC2, OLD, 0x80000001, 1))
if __name__ == "__main__": unittest.main()
