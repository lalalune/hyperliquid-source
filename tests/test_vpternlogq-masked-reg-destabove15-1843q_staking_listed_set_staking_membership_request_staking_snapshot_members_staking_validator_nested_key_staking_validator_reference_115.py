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

def machine(mod, k=None, xmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (xmm or {}).items(): m.xmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def pack(vals):
    return vals[0] | vals[1] << 64

def model(a_vals, b_vals, c_vals, imm, mask, z):
    out = []
    for i in range(2):
        if mask >> i & 1:
            lane = 0
            for bit in range(64):
                idx = ((a_vals[i] >> bit) & 1) << 2 | ((b_vals[i] >> bit) & 1) << 1 | ((c_vals[i] >> bit) & 1)
                lane |= ((imm >> idx) & 1) << bit
            out.append(lane)
        else:
            out.append(0 if z else a_vals[i])
    return pack(out)

class MaskedRegDestAbove15Vpternlogq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0xED, 0x02, 0x25, 0xCB, 0x96], ("x", 17), ("x", 3), 18 | 2 << 5 | 0x96 << 9),
                    ([0x62, 0x23, 0xFD, 0x0F, 0x25, 0xFB, 0xFF], ("x", 31), ("x", 19), 0 | 7 << 5 | 0xFF << 9),
                    ([0x62, 0xE3, 0x85, 0x01, 0x25, 0xC0, 0x00], ("x", 16), ("x", 0), 31 | 1 << 5),
                    ([0x62, 0x83, 0xF5, 0x83, 0x25, 0xE7, 0x55], ("x", 20), ("x", 31), 17 | 3 << 5 | 1 << 8 | 0x55 << 9),
                ]
                for raw, a, b, cc in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpternlogq", a, b, 16, cc, 7))
                base = [0x62, 0xE3, 0xED, 0x02, 0x25, 0xCB, 0x96]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xEF),
                                 (2, 0x6D), (2, 0xE9), (2, 0xEC), (2, 0xEE),
                                 (3, 0x00), (3, 0x22), (3, 0x42), (3, 0x12),
                                 (4, 0x24), (4, 0x26),
                                 (5, 0x48)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                a = [0xFEDCBA9876543210, 0x0123456789ABCDEF]
                b = [0xAAAAAAAAAAAAAAAA, 0x5555555555555555]
                c = [0, 0xFFFFFFFFFFFFFFFF]
                for mask in [0, 1, 2, 3, 0xFF]:
                    m = machine(mod, k={2: mask}, xmm={17: pack(a), 18: pack(b), 3: pack(c)})
                    m.step(dec(mod, [0x62, 0xE3, 0xED, 0x02, 0x25, 0xCB, 0x96]))
                    self.assertEqual(m.xmm[17], model(a, b, c, 0x96, mask, 0), mask)
                # zeroing, imm 0xff, dest16 src1 xmm31 src2 xmm0 k1
                m = machine(mod, k={1: 1}, xmm={16: pack(a), 31: pack(b), 0: pack(c)})
                m.step(dec(mod, [0x62, 0xE3, 0x85, 0x81, 0x25, 0xC0, 0xFF]))
                self.assertEqual(m.xmm[16], model(a, b, c, 0xFF, 1, 1))
                # dest aliases src1 (xmm20{k3}{z}, xmm20, xmm31, 0x55):
                # src1 vvvv inverted 20 low4=4 -> vvvv=1011, P1=0xDD, V'=0
                m = machine(mod, k={3: 3}, xmm={20: pack(a), 31: pack(c)})
                m.step(dec(mod, [0x62, 0x83, 0xDD, 0x83, 0x25, 0xE7, 0x55]))
                self.assertEqual(m.xmm[20], model(a, a, c, 0x55, 3, 1))
if __name__ == "__main__":
    unittest.main()
