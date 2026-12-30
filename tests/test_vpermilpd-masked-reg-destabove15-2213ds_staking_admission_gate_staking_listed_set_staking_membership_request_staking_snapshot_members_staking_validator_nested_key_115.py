import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_admission_gate115  # noqa: E402
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
MODULES = [staking_admission_gate115, staking_listed_set115, staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115]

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

def model(src, old, mask, z, imm):
    out = []
    for i in range(2):
        if mask >> i & 1:
            out.append(src[(imm >> (4 * i)) & 1] & 0xFFFFFFFFFFFFFFFF)
        elif z:
            out.append(0)
        else:
            out.append(old[i] & 0xFFFFFFFFFFFFFFFF)
    return pack(out)

class MaskedRegDestAbove15Vpermilpd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0xFD, 0x0A, 0x05, 0xCC, 0x11], 17, ("x", 4), 2 << 5 | 0x11 << 9, 7),
                    ([0x62, 0x23, 0xFD, 0x0F, 0x05, 0xFB, 0x01], 31, ("x", 19), 7 << 5 | 0x01 << 9, 7),
                    ([0x62, 0xE3, 0xFD, 0x09, 0x05, 0xC0, 0x10], 16, ("x", 0), 1 << 5 | 0x10 << 9, 7),
                    ([0x62, 0xE3, 0xFD, 0x8A, 0x05, 0xCC, 0x11], 17, ("x", 4), 2 << 5 | 1 << 8 | 0x11 << 9, 7),
                    ([0x62, 0x03, 0xFD, 0x0B, 0x05, 0xC7, 0x00], 24, ("x", 31), 3 << 5, 7),
                    ([0x62, 0x43, 0xFD, 0x8D, 0x05, 0xC8, 0x11], 25, ("x", 8), 5 << 5 | 1 << 8 | 0x11 << 9, 7),
                    ([0x62, 0xA3, 0xFD, 0x0E, 0x05, 0xE0, 0x10], 20, ("x", 16), 6 << 5 | 0x10 << 9, 7),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpermilpd", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE3, 0xFD, 0x0A, 0x05, 0xCC, 0x11]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xEB),
                                 (2, 0x7D), (2, 0xF5), (2, 0xFC), (2, 0xFE), (2, 0xFF), (2, 0xED),
                                 (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x02), (3, 0x88),
                                 (4, 0x04), (4, 0x06), (4, 0x09),
                                 (5, 0x4C), (5, 0x0C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                src = [0x0123456789ABCDEF, 0xFEDCBA9876543210]
                old = [100, 200]
                for imm in [0x00, 0x01, 0x10, 0x11, 0xEE, 0xFF, 0x5A]:
                    for mask in [0, 1, 2, 3]:
                        m = machine(mod, k={2: mask},
                                    xmm={17: pack(old), 4: pack(src)})
                        m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x0A, 0x05, 0xCC, imm]))
                        self.assertEqual(m.xmm[17], model(src, old, mask, 0, imm), (imm, mask))
                        m = machine(mod, k={2: mask},
                                    xmm={17: pack(old), 4: pack(src)})
                        m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x8A, 0x05, 0xCC, imm]))
                        self.assertEqual(m.xmm[17], model(src, old, mask, 1, imm), (imm, mask))
                # dest aliases src (xmm17)
                m = machine(mod, k={2: 3}, xmm={17: pack(src)})
                m.step(dec(mod, [0x62, 0xA3, 0xFD, 0x0A, 0x05, 0xC9, 0x11]))
                self.assertEqual(m.xmm[17], model(src, src, 3, 0, 0x11))
                m = machine(mod, k={2: 1}, xmm={17: pack(src)})
                m.step(dec(mod, [0x62, 0xA3, 0xFD, 0x8A, 0x05, 0xC9, 0x01]))
                self.assertEqual(m.xmm[17], model(src, src, 1, 1, 0x01))
                # src xmm31 / dest xmm24, and zeroing dest xmm25 src xmm8
                m = machine(mod, k={3: 3}, xmm={24: pack(old), 31: pack(src)})
                m.step(dec(mod, [0x62, 0x03, 0xFD, 0x0B, 0x05, 0xC7, 0x10]))
                self.assertEqual(m.xmm[24], model(src, old, 3, 0, 0x10))
                m = machine(mod, k={5: 2}, xmm={25: pack(old), 8: pack(src)})
                m.step(dec(mod, [0x62, 0x43, 0xFD, 0x8D, 0x05, 0xC8, 0x11]))
                self.assertEqual(m.xmm[25], model(src, old, 2, 1, 0x11))
if __name__ == "__main__":
    unittest.main()
