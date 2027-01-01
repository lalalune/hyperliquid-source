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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
S1 = [1152921504606846976, 1225261677444923649, 1297601850283000322, 1369942023121076995, 1442282195959153668, 1514622368797230341, 1586962541635307014, 1659302714473383687]
S2 = [2305843009213693952, 2450523354889847298, 2595203700566000644, 2739884046242153990, 2884564391918307336, 3029244737594460682, 3173925083270614028, 3318605428946767374]
OLD = [3458764513820540928, 3675785032334770947, 3892805550849000966, 4109826069363230985, 4326846587877461004, 4543867106391691023, 4760887624905921042, 4977908143420151061]
def model(s1, s2, old, mask, z, imm):
    out = []
    for lane in range(8):
        chunk = lane // 2
        sel = imm >> (2 * chunk) & 3
        cand = (s1 if chunk < 2 else s2)[2 * sel + lane % 2]
        if mask >> lane & 1: out.append(cand)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 227, 213, 74, 67, 204, 27], 17, ('x', 4), 13906, 7), ([98, 227, 213, 202, 67, 204, 27], 17, ('x', 4), 13914, 7), ([98, 35, 221, 199, 67, 252, 228], 31, ('x', 20), 117071, 7), ([98, 227, 253, 73, 67, 192, 0], 16, ('x', 0), 1, 7), ([98, 131, 213, 74, 67, 207, 255], 17, ('x', 31), 130642, 7), ([98, 35, 253, 67, 67, 192, 27], 24, ('x', 16), 14083, 7), ([98, 67, 181, 205, 67, 201, 228], 25, ('x', 9), 116893, 7), ([98, 163, 245, 198, 67, 225, 0], 20, ('x', 17), 286, 7), ([98, 163, 245, 66, 67, 201, 27], 17, ('x', 17), 14098, 7), ([98, 3, 157, 68, 67, 244, 255], 30, ('x', 28), 131012, 7), ([98, 227, 213, 74, 67, 204, 0], 17, ('x', 4), 82, 7), ([98, 227, 213, 74, 67, 204, 255], 17, ('x', 4), 130642, 7), ([98, 227, 213, 74, 67, 204, 228], 17, ('x', 4), 116818, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vshufi64x2", ("x", a), b, 64, cc, size))
                base = [98, 227, 213, 74, 67, 204, 27]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 226), (1, 243), (2, 85), (2, 209), (2, 212), (2, 214), (2, 215), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (4, 66), (4, 68), (4, 26), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 65535]:
                    for raw, z, imm in (([98, 227, 213, 74, 67, 204, 27], 0, 0x1b), ([98, 227, 213, 202, 67, 204, 27], 1, 0x1b), ([98, 227, 213, 74, 67, 204, 0], 0, 0x00), ([98, 227, 213, 74, 67, 204, 255], 0, 0xff), ([98, 227, 213, 74, 67, 204, 228], 0, 0xe4)):
                        m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, z, imm), (hex(mask), z, hex(imm)))
                        self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, z, imm) & ((1 << 128) - 1))
                m = machine(mod, k={2: 0xB0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 163, 245, 66, 67, 201, 27]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xB0, 0, 0x1b))
                m = machine(mod, k={5: 0xC0}, zmm={25: pack(OLD), 9: pack(S1)})
                m.step(dec(mod, [98, 67, 181, 205, 67, 201, 228]))
                self.assertEqual(m.zmm[25], model(S1, S1, OLD, 0xC0, 1, 0xe4))
                m = machine(mod, k={7: 0xF0}, zmm={31: pack(OLD), 20: pack(S1)})
                m.step(dec(mod, [98, 35, 221, 199, 67, 252, 228]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xF0, 1, 0xe4))
                m = machine(mod, k={1: 0x0F}, zmm={16: pack(OLD), 0: pack(S2)})
                m.step(dec(mod, [98, 227, 253, 73, 67, 192, 0]))
                self.assertEqual(m.zmm[16], model(S2, S2, OLD, 0x0F, 0, 0x00))
if __name__ == "__main__": unittest.main()
