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

def model(old, a_vals, b_vals, imm8, mask, z):
    out = []
    for i, (o, a, b) in enumerate(zip(old, a_vals, b_vals)):
        if mask >> i & 1:
            lane = 0
            for j in range(32):
                idx = ((o >> j & 1) << 2 | (a >> j & 1) << 1 | b >> j & 1)
                if imm8 >> idx & 1:
                    lane |= 1 << j
            out.append(lane)
        else:
            out.append(0 if z else o)
    return pack(out)

class MaskedRegDestAbove15Vpternlogd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0x65, 0x0A, 0x25, 0xCD, 0x96], 17, ("x", 5), 0x96 | 3 << 8 | 2 << 12, 7),
                    ([0x62, 0x23, 0x7D, 0x8F, 0x25, 0xFB, 0xFF], 31, ("x", 19), 0xFF | 0 << 8 | 7 << 12 | 1 << 15, 7),
                    ([0x62, 0xE3, 0x05, 0x09, 0x25, 0xC0, 0x00], 16, ("x", 0), 0x00 | 15 << 8 | 1 << 12, 7),
                    ([0x62, 0x03, 0x6D, 0x0B, 0x25, 0xC7, 0x5A], 24, ("x", 31), 0x5A | 2 << 8 | 3 << 12, 7),
                    ([0x62, 0xC3, 0x75, 0x8C, 0x25, 0xE0, 0xA5], 20, ("x", 8), 0xA5 | 1 << 8 | 4 << 12 | 1 << 15, 7),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpternlogd", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE3, 0x65, 0x0A, 0x25, 0xCD, 0x96]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE7), (1, 0xEB),
                                 (2, 0xE5), (2, 0x64), (2, 0x66), (2, 0x67), (2, 0x61),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x02), (3, 0x08),
                                 (4, 0x24), (4, 0x26),
                                 (5, 0x4D), (5, 0x0D)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                old = [0xAAAAAAAA, 0xF0F0F0F0, 0, 0x12345678]
                a_vals = [0x33333333, 0x55555555, 0xFFFFFFFF, 0x0F0F0F0F]
                b_vals = [0x0F0F0F0F, 0xAAAAAAAA, 0x12345678, 0xFF00FF00]
                for mask in [0, 1, 2, 5, 0xA, 0xF, 0xFF]:
                    m = machine(mod, k={2: mask},
                                xmm={17: pack(old), 3: pack(a_vals), 5: pack(b_vals)})
                    m.step(dec(mod, [0x62, 0xE3, 0x65, 0x0A, 0x25, 0xCD, 0x96]))
                    self.assertEqual(m.xmm[17], model(old, a_vals, b_vals, 0x96, mask, 0), mask)
                # zeroing, imm 0xff, dest xmm31, src2 xmm19
                for mask in range(16):
                    m = machine(mod, k={7: mask},
                                xmm={31: pack(old), 0: pack(a_vals), 19: pack(b_vals)})
                    m.step(dec(mod, [0x62, 0x23, 0x7D, 0x8F, 0x25, 0xFB, 0xFF]))
                    self.assertEqual(m.xmm[31], model(old, a_vals, b_vals, 0xFF, mask, 1), mask)
                # imm 0x00 merging keeps masked-off, zeroes masked-on; dest xmm16
                m = machine(mod, k={1: 0x5},
                            xmm={16: pack(old), 15: pack(a_vals), 0: pack(b_vals)})
                m.step(dec(mod, [0x62, 0xE3, 0x05, 0x09, 0x25, 0xC0, 0x00]))
                self.assertEqual(m.xmm[16], model(old, a_vals, b_vals, 0x00, 0x5, 0))
if __name__ == "__main__":
    unittest.main()
