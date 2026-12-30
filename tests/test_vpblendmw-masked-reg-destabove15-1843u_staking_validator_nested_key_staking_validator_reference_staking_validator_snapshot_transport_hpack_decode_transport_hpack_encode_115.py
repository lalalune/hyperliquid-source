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

def machine(mod, k=None, regs=None, xmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (xmm or {}).items(): m.xmm[i] = v; m.zmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def pack(vals):
    out = 0
    for i, v in enumerate(vals):
        out |= (v & 0xFFFF) << (16 * i)
    return out

def model(a_vals, b_vals, mask, z):
    return pack([b_vals[i] if mask >> i & 1 else (0 if z else a_vals[i]) for i in range(8)])

class MaskedRegDestAbove15Vpblendmw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xED, 0x02, 0x66, 0xCB], 17, ("x", 3), 18 | 2 << 5, 6),
                    ([0x62, 0x22, 0xFD, 0x8F, 0x66, 0xFB], 31, ("x", 19), 0 | 7 << 5 | 1 << 8, 6),
                    ([0x62, 0xE2, 0x85, 0x01, 0x66, 0xC0], 16, ("x", 0), 31 | 1 << 5, 6),
                    ([0x62, 0x02, 0xF5, 0x03, 0x66, 0xC7], 24, ("x", 31), 17 | 3 << 5, 6),
                    ([0x62, 0xC2, 0xD5, 0x0C, 0x66, 0xE0], 20, ("x", 8), 5 | 4 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpblendmw", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE2, 0xED, 0x02, 0x66, 0xCB]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xEA), (1, 0xE1), (1, 0xE3), (1, 0xE0),
                                 (2, 0x6D), (2, 0xE9), (2, 0xEC), (2, 0xEE), (2, 0xEF),
                                 (3, 0x22), (3, 0x42), (3, 0x62), (3, 0x12), (3, 0x00),
                                 (4, 0x65), (4, 0x64), (4, 0x67),
                                 (5, 0x48), (5, 0x08), (5, 0x0B)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                a_vals = [1000, 1001, 1002, 1003, 1004, 1005, 1006, 1007]
                b_vals = [8000, 8001, 8002, 8003, 8004, 8005, 8006, 8007]
                for mask in range(256):
                    m = machine(mod, k={2: mask},
                                xmm={17: pack([9] * 8), 18: pack(a_vals), 3: pack(b_vals)})
                    m.zmm[17] |= 0xFF << 200
                    m.step(dec(mod, [0x62, 0xE2, 0xED, 0x02, 0x66, 0xCB]))
                    self.assertEqual(m.xmm[17], model(a_vals, b_vals, mask, 0), mask)
                    self.assertEqual(m.zmm[17], model(a_vals, b_vals, mask, 0), mask)
                    # zeroing form k7, dest31 src1 xmm0 src2 xmm19
                    m = machine(mod, k={7: mask},
                                xmm={31: pack([9] * 8), 0: pack(a_vals), 19: pack(b_vals)})
                    m.step(dec(mod, [0x62, 0x22, 0xFD, 0x8F, 0x66, 0xFB]))
                    self.assertEqual(m.xmm[31], model(a_vals, b_vals, mask, 1), mask)
                # dest aliases src1 (xmm16{k1}, xmm31, xmm0) via src1=dest variant:
                # xmm17{k2=5}, xmm17, xmm3 merging
                m = machine(mod, k={2: 5}, xmm={17: pack(a_vals), 3: pack(b_vals)})
                m.step(dec(mod, [0x62, 0xE2, 0xF5, 0x02, 0x66, 0xCB]))
                self.assertEqual(m.xmm[17], model(a_vals, b_vals, 5, 0))
                # dest aliases src2: xmm17{k2=0xA}, xmm18, xmm17
                m = machine(mod, k={2: 0xA}, xmm={17: pack(b_vals), 18: pack(a_vals)})
                m.step(dec(mod, [0x62, 0xA2, 0xED, 0x02, 0x66, 0xC9]))
                self.assertEqual(m.xmm[17], model(a_vals, b_vals, 0xA, 0))
                # selector bits above lane count ignored
                m = machine(mod, k={2: 0xFF05}, xmm={18: pack(a_vals), 3: pack(b_vals)})
                m.step(dec(mod, [0x62, 0xE2, 0xED, 0x02, 0x66, 0xCB]))
                self.assertEqual(m.xmm[17], model(a_vals, b_vals, 5, 0))
if __name__ == "__main__":
    unittest.main()
