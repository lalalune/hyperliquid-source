import struct, sys, unittest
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

def packw(vals):
    out = 0
    for i, v in enumerate(vals):
        out |= (v & 0xFFFF) << (16 * i)
    return out

def model(a_words, b_words, old, mask, z):
    out = []
    for i, w in enumerate(a_words + b_words):
        if mask >> i & 1:
            out.append(max(-128, min(127, w)) & 0xFF)
        elif z:
            out.append(0)
        else:
            out.append(old[i])
    return pack(out)

class MaskedRegDestAbove15Vpacksswb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x65, 0x0A, 0x63, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6),
                    ([0x62, 0x21, 0x7D, 0x0F, 0x63, 0xFB], 31, ("x", 19), 0 | 7 << 5, 6),
                    ([0x62, 0xE1, 0x05, 0x09, 0x63, 0xC0], 16, ("x", 0), 15 | 1 << 5, 6),
                    ([0x62, 0xE1, 0x65, 0x8A, 0x63, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6),
                    ([0x62, 0x01, 0x75, 0x03, 0x63, 0xC7], 24, ("x", 31), 17 | 3 << 5, 6),
                    ([0x62, 0x41, 0x05, 0x85, 0x63, 0xC8], 25, ("x", 8), 31 | 5 << 5 | 1 << 8, 6),
                    ([0x62, 0xA1, 0x7D, 0x06, 0x63, 0xE0], 20, ("x", 16), 16 | 6 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpacksswb", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE1, 0x65, 0x0A, 0x63, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE3), (1, 0xE9),
                                 (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67),
                                 (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (3, 0x88),
                                 (4, 0x62), (4, 0x64), (4, 0x67),
                                 (5, 0x4C), (5, 0x0C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                a_words = [-32768, -129, -128, -1, 0, 1, 127, 128]
                b_words = [255, 256, -256, 1000, -1000, 42, -42, 32767]
                old = list(range(100, 116))
                for mask in [0, 1, 2, 3, 7, 0xF, 0xFF, 0xF7F7, 0xFFFF, 0xAAAA]:
                    m = machine(mod, k={2: mask},
                                xmm={17: pack(old), 3: packw(a_words), 4: packw(b_words)})
                    m.step(dec(mod, [0x62, 0xE1, 0x65, 0x0A, 0x63, 0xCC]))
                    self.assertEqual(m.xmm[17], model(a_words, b_words, old, mask, 0), mask)
                    m = machine(mod, k={2: mask},
                                xmm={17: pack(old), 3: packw(a_words), 4: packw(b_words)})
                    m.step(dec(mod, [0x62, 0xE1, 0x65, 0x8A, 0x63, 0xCC]))
                    self.assertEqual(m.xmm[17], model(a_words, b_words, old, mask, 1), mask)
                # dest aliases src2 (xmm17) and src1 (xmm17)
                m = machine(mod, k={2: 0xFFFF}, xmm={17: packw(b_words), 3: packw(a_words)})
                m.step(dec(mod, [0x62, 0xA1, 0x65, 0x0A, 0x63, 0xC9]))
                self.assertEqual(m.xmm[17], model(a_words, b_words, [0] * 16, 0xFFFF, 0))
                m = machine(mod, k={2: 0x0FF0}, xmm={17: packw(a_words), 4: packw(b_words)})
                m.step(dec(mod, [0x62, 0xE1, 0x75, 0x02, 0x63, 0xCC]))
                old_alias = [(packw(a_words) >> (8 * i)) & 0xFF for i in range(16)]
                self.assertEqual(m.xmm[17], model(a_words, b_words, old_alias, 0x0FF0, 0))
                # src1 xmm31 / dest xmm25 zeroing endpoint
                m = machine(mod, k={5: 0xFFFF}, xmm={25: pack(old), 31: packw(a_words), 8: packw(b_words)})
                m.step(dec(mod, [0x62, 0x41, 0x05, 0x85, 0x63, 0xC8]))
                self.assertEqual(m.xmm[25], model(a_words, b_words, old, 0xFFFF, 1))
if __name__ == "__main__":
    unittest.main()
