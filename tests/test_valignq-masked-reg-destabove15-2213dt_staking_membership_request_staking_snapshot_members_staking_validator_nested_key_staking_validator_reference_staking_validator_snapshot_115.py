import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
MODULES = [staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115]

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
        out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

def model(a, b, old, mask, z, imm):
    # a = src1 (vvvv) high half, b = src2 (r/m) low half, count = imm & 1
    concat = [b[0], b[1], a[0], a[1]]
    count = imm & 1
    out = []
    for i in range(2):
        if mask >> i & 1:
            out.append(concat[count + i] & 0xFFFFFFFFFFFFFFFF)
        elif z:
            out.append(0)
        else:
            out.append(old[i] & 0xFFFFFFFFFFFFFFFF)
    return pack(out)

class MaskedRegDestAbove15Valignq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0xE5, 0x0A, 0x03, 0xCC, 0x01], 17, ("x", 4), 3 | 2 << 5 | 1 << 9, 7),
                    ([0x62, 0x23, 0xFD, 0x8F, 0x03, 0xFB, 0x85], 31, ("x", 19), 0 | 7 << 5 | 1 << 8 | 0x85 << 9, 7),
                    ([0x62, 0xE3, 0x85, 0x09, 0x03, 0xC0, 0x00], 16, ("x", 0), 15 | 1 << 5, 7),
                    ([0x62, 0xE3, 0xE5, 0x8A, 0x03, 0xCC, 0x02], 17, ("x", 4), 3 | 2 << 5 | 1 << 8 | 2 << 9, 7),
                    ([0x62, 0x03, 0xF5, 0x03, 0x03, 0xC7, 0x03], 24, ("x", 31), 17 | 3 << 5 | 3 << 9, 7),
                    ([0x62, 0x43, 0x85, 0x85, 0x03, 0xC8, 0xFF], 25, ("x", 8), 31 | 5 << 5 | 1 << 8 | 0xFF << 9, 7),
                    ([0x62, 0xA3, 0xFD, 0x06, 0x03, 0xE0, 0x41], 20, ("x", 16), 16 | 6 << 5 | 0x41 << 9, 7),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("valignq", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE3, 0xE5, 0x0A, 0x03, 0xCC, 0x01]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xEB), (1, 0xEF),
                                 (2, 0x65), (2, 0xE1), (2, 0xE4), (2, 0xE6), (2, 0xE7),
                                 (3, 0x4A), (3, 0x2A), (3, 0x1A), (3, 0x08), (3, 0x88),
                                 (4, 0x04), (4, 0xFF), (4, 0x00),
                                 (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                a = [0xA0A0A0A0A0A0A0A0, 0xA1A1A1A1A1A1A1A1]
                b = [0xB0B0B0B0B0B0B0B0, 0xB1B1B1B1B1B1B1B1]
                old = [100, 200]
                for imm in (0, 1, 2, 3, 0x85, 0xFF):
                    for mask in range(4):
                        raw = [0x62, 0xE3, 0xE5, 0x0A, 0x03, 0xCC, imm]
                        m = machine(mod, k={2: mask},
                                    xmm={17: pack(old), 3: pack(a), 4: pack(b)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.xmm[17], model(a, b, old, mask, 0, imm), (imm, mask))
                        rawz = [0x62, 0xE3, 0xE5, 0x8A, 0x03, 0xCC, imm]
                        m = machine(mod, k={2: mask},
                                    xmm={17: pack(old), 3: pack(a), 4: pack(b)})
                        m.step(dec(mod, rawz))
                        self.assertEqual(m.xmm[17], model(a, b, old, mask, 1, imm), (imm, mask))
                # dest aliases src1 (xmm17) and src2 (xmm17)
                m = machine(mod, k={2: 0x3}, xmm={17: pack(a), 4: pack(b)})
                m.step(dec(mod, [0x62, 0xE3, 0xF5, 0x02, 0x03, 0xCC, 0x01]))
                self.assertEqual(m.xmm[17], model(a, b, a, 0x3, 0, 1))
                m = machine(mod, k={2: 0x3}, xmm={17: pack(b), 3: pack(a)})
                m.step(dec(mod, [0x62, 0xA3, 0xE5, 0x0A, 0x03, 0xC9, 0x01]))
                self.assertEqual(m.xmm[17], model(a, b, b, 0x3, 0, 1))
                # src1 xmm31 / dest xmm25 zeroing endpoint, imm8 0xff
                m = machine(mod, k={5: 0x3}, xmm={25: pack(old), 31: pack(a), 8: pack(b)})
                m.step(dec(mod, [0x62, 0x43, 0x85, 0x85, 0x03, 0xC8, 0xFF]))
                self.assertEqual(m.xmm[25], model(a, b, old, 0x3, 1, 0xFF))
if __name__ == "__main__":
    unittest.main()
