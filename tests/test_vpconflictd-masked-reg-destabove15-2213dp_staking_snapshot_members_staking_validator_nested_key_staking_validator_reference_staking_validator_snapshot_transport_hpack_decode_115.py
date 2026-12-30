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
        out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

def model(src, old, mask, z):
    out = []
    for i in range(4):
        if mask >> i & 1:
            lane = 0
            for j in range(i):
                if src[j] == src[i]:
                    lane |= 1 << j
            out.append(lane)
        elif z:
            out.append(0)
        else:
            out.append(old[i] & 0xFFFFFFFF)
    return pack(out)

class MaskedRegDestAbove15Vpconflictd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x7D, 0x0A, 0xC4, 0xCC], 17, ("x", 4), 2, 6),
                    ([0x62, 0x22, 0x7D, 0x0F, 0xC4, 0xFB], 31, ("x", 19), 7, 6),
                    ([0x62, 0xE2, 0x7D, 0x09, 0xC4, 0xC0], 16, ("x", 0), 1, 6),
                    ([0x62, 0xE2, 0x7D, 0x8A, 0xC4, 0xCC], 17, ("x", 4), 2 | 1 << 3, 6),
                    ([0x62, 0x02, 0x7D, 0x0B, 0xC4, 0xC7], 24, ("x", 31), 3, 6),
                    ([0x62, 0x42, 0x7D, 0x8D, 0xC4, 0xC8], 25, ("x", 8), 5 | 1 << 3, 6),
                    ([0x62, 0xA2, 0x7D, 0x0E, 0xC4, 0xE0], 20, ("x", 16), 6, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpconflictd", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE2, 0x7D, 0x0A, 0xC4, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xEA),
                                 (2, 0xFD), (2, 0x75), (2, 0x79), (2, 0x7E), (2, 0x7C),
                                 (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (3, 0x88), (3, 0x02),
                                 (4, 0xC5), (4, 0xFF),
                                 (5, 0x4C), (5, 0x0C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                src = [10, 20, 10, 10]
                old = [100, 200, 300, 400]
                for mask in range(16):
                    m = machine(mod, k={2: mask},
                                xmm={17: pack(old), 4: pack(src)})
                    m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x0A, 0xC4, 0xCC]))
                    self.assertEqual(m.xmm[17], model(src, old, mask, 0), mask)
                    m = machine(mod, k={2: mask},
                                xmm={17: pack(old), 4: pack(src)})
                    m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x8A, 0xC4, 0xCC]))
                    self.assertEqual(m.xmm[17], model(src, old, mask, 1), mask)
                # all equal and all distinct endpoints
                m = machine(mod, k={2: 0xF}, xmm={17: pack(old), 4: pack([7, 7, 7, 7])})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x0A, 0xC4, 0xCC]))
                self.assertEqual(m.xmm[17], model([7, 7, 7, 7], old, 0xF, 0))
                m = machine(mod, k={2: 0xF}, xmm={17: pack(old), 4: pack([1, 2, 3, 4])})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x0A, 0xC4, 0xCC]))
                self.assertEqual(m.xmm[17], 0)
                # dest aliases src (xmm17)
                m = machine(mod, k={2: 0xF}, xmm={17: pack(src)})
                m.step(dec(mod, [0x62, 0xA2, 0x7D, 0x0A, 0xC4, 0xC9]))
                self.assertEqual(m.xmm[17], model(src, src, 0xF, 0))
                # dest xmm25 zeroing endpoint, src xmm8
                m = machine(mod, k={5: 0x5}, xmm={25: pack(old), 8: pack(src)})
                m.step(dec(mod, [0x62, 0x42, 0x7D, 0x8D, 0xC4, 0xC8]))
                self.assertEqual(m.xmm[25], model(src, old, 0x5, 1))
if __name__ == "__main__":
    unittest.main()
