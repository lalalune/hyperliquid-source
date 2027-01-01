import sys, unittest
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
def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
SRC = [4096, 4369, 4642, 4915, 5188, 5461, 5734, 6007, 6280, 6553, 6826, 7099, 7372, 7645, 7918, 8191, 8464, 8737, 9010, 9283, 9556, 9829, 10102, 10375, 10648, 10921, 11194, 11467, 11740, 12013, 12286, 12559]; OLD = [61440, 61697, 61954, 62211, 62468, 62725, 62982, 63239, 63496, 63753, 64010, 64267, 64524, 64781, 65038, 65295, 16, 273, 530, 787, 1044, 1301, 1558, 1815, 2072, 2329, 2586, 2843, 3100, 3357, 3614, 3871]
def model(src, old, mask, z, imm):
    out = []
    for lane in range(32):
        sel = (lane & ~7) + ((imm >> (2 * (lane & 3))) & 3) if lane & 7 < 4 else lane
        if mask >> lane & 1: out.append(src[sel])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15Imm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 127, 74, 112, 209, 27], 2, ('x', 17), 434, 7), ([98, 177, 127, 202, 112, 209, 27], 2, ('x', 17), 442, 7), ([98, 17, 127, 207, 112, 255, 228], 15, ('x', 31), 3663, 7), ([98, 177, 127, 73, 112, 192, 0], 0, ('x', 16), 1, 7), ([98, 49, 127, 75, 112, 204, 108], 9, ('x', 20), 1731, 7), ([98, 17, 127, 205, 112, 197, 255], 8, ('x', 29), 4093, 7), ([98, 177, 127, 78, 112, 251, 147], 7, ('x', 19), 2358, 7), ([98, 177, 127, 76, 112, 221, 78], 3, ('x', 21), 1252, 7), ([98, 49, 127, 74, 112, 230, 177], 12, ('x', 22), 2834, 7), ([98, 177, 127, 73, 112, 201, 27], 1, ('x', 17), 433, 7), ([98, 145, 127, 73, 112, 232, 216], 5, ('x', 24), 3457, 7), ([98, 49, 127, 79, 112, 208, 39], 10, ('x', 16), 631, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpshuflw", ("x", a), b, 64, cc, size))
                base = [98, 177, 127, 74, 112, 209, 27]; bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 255), (2, 123), (2, 7), (2, 124), (2, 125), (2, 126), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 113), (4, 111), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 65535, 1103806595071, 305419896]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 127, 74, 112, 209, 27]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0, 0x1B), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0, 0x1B) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 127, 202, 112, 209, 27]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1, 0x1B), hex(mask))
                m = machine(mod, k={7: 0xFFFFFFFF}, zmm={31: pack(SRC)})
                m.step(dec(mod, [98, 17, 127, 207, 112, 255, 228])); self.assertEqual(m.zmm[15], model(SRC, OLD, 0xFFFFFFFF, 1, 0xE4))
                m = machine(mod, k={1: 0x55555555}, zmm={16: pack(SRC)})
                m.step(dec(mod, [98, 177, 127, 73, 112, 192, 0])); self.assertEqual(m.zmm[0], model(SRC, [0]*32, 0x55555555, 0, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={20: pack(SRC)})
                m.step(dec(mod, [98, 49, 127, 75, 112, 204, 108])); self.assertEqual(m.zmm[9], model(SRC, [0]*32, 0xAAAAAAAA, 0, 0x6C))
                m = machine(mod, k={5: 0xFFFFFFFF}, zmm={29: pack(SRC)})
                m.step(dec(mod, [98, 17, 127, 205, 112, 197, 255])); self.assertEqual(m.zmm[8], model(SRC, OLD, 0xFFFFFFFF, 1, 0xFF))
    def test_anchors(self):
        for mod in MODULES:
            # imm 0x1B per 128-bit lane: low words 3,2,1,0 ; high words copied
            m = machine(mod, k={2: 0xFFFFFFFF}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 127, 74, 112, 209, 27]))
            exp = []
            for chunk in range(4):
                b = chunk * 8
                exp += [SRC[b+3], SRC[b+2], SRC[b+1], SRC[b], SRC[b+4], SRC[b+5], SRC[b+6], SRC[b+7]]
            self.assertEqual(m.zmm[2], pack(exp))
            m = machine(mod, k={2: 0xAAAAAAAA}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 127, 74, 112, 209, 27]))
            self.assertEqual(m.zmm[2] & 0xFFFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, SRC[2])
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFF, OLD[4])
            self.assertEqual((m.zmm[2] >> 80) & 0xFFFF, SRC[5])
            self.assertEqual((m.zmm[2] >> (16*24)) & 0xFFFF, OLD[24])
            self.assertEqual((m.zmm[2] >> (16*25)) & 0xFFFF, SRC[26])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 127, 74, 112, 209, 27])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 127, 202, 112, 209, 27])); self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
