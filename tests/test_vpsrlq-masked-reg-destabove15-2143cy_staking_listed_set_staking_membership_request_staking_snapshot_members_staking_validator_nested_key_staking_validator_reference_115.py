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

MASK64 = (1 << 64) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals):
        out |= (v & MASK64) << (64 * i)
    return out

def model(a, count, old, mask, z):
    out = []
    for i in range(2):
        if mask >> i & 1:
            out.append(0 if count >= 64 else (a[i] & MASK64) >> count)
        elif z:
            out.append(0)
        else:
            out.append(old[i] & MASK64)
    return pack(out)

class MaskedRegDestAbove15Vpsrlq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0xE5, 0x0A, 0xD3, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6),
                    ([0x62, 0x21, 0xFD, 0x0F, 0xD3, 0xFB], 31, ("x", 19), 0 | 7 << 5, 6),
                    ([0x62, 0xE1, 0x85, 0x09, 0xD3, 0xC0], 16, ("x", 0), 15 | 1 << 5, 6),
                    ([0x62, 0xE1, 0xE5, 0x8A, 0xD3, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6),
                    ([0x62, 0x01, 0xF5, 0x03, 0xD3, 0xC7], 24, ("x", 31), 17 | 3 << 5, 6),
                    ([0x62, 0x41, 0x85, 0x85, 0xD3, 0xC8], 25, ("x", 8), 31 | 5 << 5 | 1 << 8, 6),
                    ([0x62, 0xA1, 0xFD, 0x06, 0xD3, 0xE0], 20, ("x", 16), 16 | 6 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpsrlq", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE1, 0xE5, 0x0A, 0xD3, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE9),
                                 (2, 0x65), (2, 0xE1), (2, 0xE4), (2, 0xE6), (2, 0xE7),
                                 (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (3, 0x88),
                                 (4, 0xD2), (4, 0xF3), (4, 0xFF),
                                 (5, 0x4C), (5, 0x0C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                a = [0x8000000000000001, 0xFEDCBA9876543210]
                old = [0x1111111111111111, 0x2222222222222222]
                for count in [0, 1, 4, 32, 63, 64, 65, 255, 1 << 63]:
                    for mask in [0, 1, 2, 3, 0xFF, 0xFC]:
                        # high qword of count src is junk and must be ignored
                        cnt = pack([count, 0xDEADBEEFCAFEBABE])
                        m = machine(mod, k={2: mask}, xmm={17: pack(old), 3: pack(a), 4: cnt})
                        m.step(dec(mod, [0x62, 0xE1, 0xE5, 0x0A, 0xD3, 0xCC]))
                        self.assertEqual(m.xmm[17], model(a, count, old, mask, 0), (count, mask))
                        m = machine(mod, k={2: mask}, xmm={17: pack(old), 3: pack(a), 4: cnt})
                        m.step(dec(mod, [0x62, 0xE1, 0xE5, 0x8A, 0xD3, 0xCC]))
                        self.assertEqual(m.xmm[17], model(a, count, old, mask, 1), (count, mask))
                # dest aliases src2 (xmm17 holds count 4 in low qword)
                m = machine(mod, k={2: 3}, xmm={17: pack([4, 9]), 3: pack(a)})
                m.step(dec(mod, [0x62, 0xA1, 0xE5, 0x0A, 0xD3, 0xC9]))
                self.assertEqual(m.xmm[17], model(a, 4, [4, 9], 3, 0))
                # dest aliases src1 (xmm17)
                m = machine(mod, k={2: 1}, xmm={17: pack(a), 4: pack([8, 0])})
                m.step(dec(mod, [0x62, 0xE1, 0xF5, 0x02, 0xD3, 0xCC]))
                self.assertEqual(m.xmm[17], model(a, 8, a, 1, 0))
                # src1 xmm31 / dest xmm25 zeroing endpoint, count 63
                m = machine(mod, k={5: 3}, xmm={25: pack(old), 31: pack(a), 8: pack([63, 0])})
                m.step(dec(mod, [0x62, 0x41, 0x85, 0x85, 0xD3, 0xC8]))
                self.assertEqual(m.xmm[25], model(a, 63, old, 3, 1))
if __name__ == "__main__":
    unittest.main()
