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
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
SRC = [1065353216, 1065353217, 1065353218, 1065353219, 1065353220, 2143289345, 1065353222, 1065353223, 1065353224, 4286578688, 1065353226, 1065353227, 1065353228, 2147483648, 1065353230, 1065353231]
OLD = [286331153, 572662306, 858993459, 1145324612, 1431655765, 1717986918, 2004318071, 2290649224, 2576980377, 2863311530, 3149642683, 3435973836, 3722304989, 4008636142, 4294967295, 286331152]
def model(src, old, imm, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            sel = (lane & ~3) | (imm >> (2 * (lane & 3)) & 3)
            out.append(src[sel] & ((1 << 32) - 1))
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 32) - 1))
    return pack(out)
class MaskedReg512Imm8SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 179, 125, 74, 4, 210, 27], 2, ('x', 18), 434, 7), ([98, 179, 125, 202, 4, 210, 27], 2, ('x', 18), 442, 7), ([98, 19, 125, 207, 4, 255, 228], 15, ('x', 31), 3663, 7), ([98, 179, 125, 73, 4, 192, 0], 0, ('x', 16), 1, 7), ([98, 51, 125, 75, 4, 204, 99], 9, ('x', 20), 1587, 7), ([98, 19, 125, 205, 4, 197, 156], 8, ('x', 29), 2509, 7), ([98, 179, 125, 78, 4, 251, 39], 7, ('x', 19), 630, 7), ([98, 179, 125, 76, 4, 221, 216], 3, ('x', 21), 3460, 7), ([98, 51, 125, 74, 4, 230, 78], 12, ('x', 22), 1250, 7), ([98, 179, 125, 73, 4, 201, 255], 1, ('x', 17), 4081, 7), ([98, 147, 125, 73, 4, 232, 85], 5, ('x', 24), 1361, 7), ([98, 51, 125, 79, 4, 208, 170], 10, ('x', 16), 2727, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermilps", ("x", a), b, 16, cc, size))
                base = [98, 179, 125, 74, 4, 210, 27]
                bad = []
                for idx, val in [(1, 243), (1, 178), (1, 176), (1, 177), (1, 163), (1, 167), (2, 253), (2, 61), (2, 124), (2, 117),  (3, 2), (3, 34), (3, 90), (3, 66), (3, 72), (4, 12), (4, 5), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0x1B, 0xE4, 0x00, 0xFF, 0x63, 0x9C, 0x55, 0xAA]:
                    raw = [98, 179, 125, 74, 4, 210, imm]
                    for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[2], model(SRC, OLD, imm, mask, 0), (hex(imm), hex(mask)))
                        self.assertEqual(m.xmm[2], model(SRC, OLD, imm, mask, 0) & ((1 << 128) - 1))
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                        m.step(dec(mod, [98, 179, 125, 202, 4, 210, imm]))
                        self.assertEqual(m.zmm[2], model(SRC, OLD, imm, mask, 1), (hex(imm), hex(mask)))
                m = machine(mod, k={7: 65535}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 19, 125, 207, 4, 255, 228]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 0xE4, 65535, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 179, 125, 73, 4, 192, 0]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 51, 125, 75, 4, 204, 99]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0x63, 0xAAAA, 0))
                m = machine(mod, k={5: 65535}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 19, 125, 205, 4, 197, 156]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 0x9C, 65535, 1))
    def test_anchors(self):
        for mod in MODULES:
            # imm 0x1B reverses dwords within each 128-bit lane
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 179, 125, 74, 4, 210, 27]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes[:4], [SRC[3], SRC[2], SRC[1], SRC[0]])
            self.assertEqual(lanes[4:8], [SRC[7], SRC[6], SRC[5], SRC[4]])
            self.assertEqual(lanes[6], 0x7FC00001)  # QNaN payload bit-exact
            self.assertEqual(lanes[12:], [SRC[15], SRC[14], SRC[13], SRC[12]])
            self.assertEqual(m.zmm[2], model(SRC, OLD, 0x1B, 65535, 0))
            # imm 0xE4 is identity
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 179, 125, 74, 4, 210, 228]))
            self.assertEqual(m.zmm[2], pack(SRC))
            # imm 0x00 broadcasts first dword of each 128-bit lane
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 179, 125, 74, 4, 210, 0]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes, [SRC[0]] * 4 + [SRC[4]] * 4 + [SRC[8]] * 4 + [SRC[12]] * 4)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 179, 125, 74, 4, 210, 27])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 179, 125, 202, 4, 210, 27])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 32768}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 179, 125, 74, 4, 210, 27]))
            self.assertEqual((m.zmm[2] >> 480) & ((1 << 32) - 1), SRC[12])
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
