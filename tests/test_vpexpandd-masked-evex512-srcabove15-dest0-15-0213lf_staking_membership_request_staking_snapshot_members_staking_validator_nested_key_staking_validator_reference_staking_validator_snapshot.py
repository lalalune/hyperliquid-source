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
SRC = [268435456, 285278465, 302121474, 318964483, 335807492, 352650501, 369493510, 386336519, 403179528, 420022537, 436865546, 453708555, 470551564, 487394573, 504237582, 521080591]
OLD = [2684354560, 2684424465, 2684494370, 2684564275, 2684634180, 2684704085, 2684773990, 2684843895, 2684913800, 2684983705, 2685053610, 2685123515, 2685193420, 2685263325, 2685333230, 2685403135]
def model(src, old, mask, z):
    out = []; j = 0
    for lane in range(16):
        if mask >> lane & 1: out.append(src[j]); j += 1
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15Dest0To15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 125, 74, 137, 210], 2, 18, 2), ([98, 178, 125, 202, 137, 210], 2, 18, 10), ([98, 18, 125, 207, 137, 255], 15, 31, 15), ([98, 178, 125, 73, 137, 192], 0, 16, 1), ([98, 50, 125, 75, 137, 204], 9, 20, 3), ([98, 18, 125, 205, 137, 197], 8, 29, 13), ([98, 178, 125, 78, 137, 251], 7, 19, 6), ([98, 178, 125, 76, 137, 221], 3, 21, 4), ([98, 50, 125, 74, 137, 230], 12, 22, 2), ([98, 178, 125, 73, 137, 201], 1, 17, 1), ([98, 146, 125, 79, 137, 232], 5, 24, 7), ([98, 50, 125, 75, 137, 208], 10, 16, 3), ([98, 18, 125, 206, 137, 246], 14, 30, 14), ([98, 146, 125, 76, 137, 244], 6, 28, 4)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpexpandd", ("x", a), ("x", b), 8, cc, 6))
                base = [98, 178, 125, 74, 137, 210]
                bad = []
                for idx, val in [(1, 242), (1, 162), (1, 176), (1, 177), (1, 179), (1, 182), (1, 186), (2, 253), (2, 117), (2, 121), (2, 124), (2, 126), (2, 127), (3, 10), (3, 42), (3, 106), (3, 90), (3, 66), (3, 72), (4, 136), (4, 138), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C, 0x1234, 1, 0x8000]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, [98, 178, 125, 74, 137, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, [98, 178, 125, 202, 137, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xAAAA}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 18, 125, 207, 137, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 0xAAAA, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 178, 125, 73, 137, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0x0F0F}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 50, 125, 75, 137, 204]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0x0F0F, 0))
                m = machine(mod, k={5: 0xFFFF}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 18, 125, 205, 137, 197]))
                self.assertEqual(m.zmm[8], pack(SRC))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 74, 137, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 202, 137, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 74, 137, 210])); self.assertEqual(m.zmm[2], pack(SRC))
            # Expand: set lanes consume successive source dwords.
            m = machine(mod, k={2: 0b101}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 74, 137, 210]))
            self.assertEqual(m.zmm[2] & ((1 << 32) - 1), SRC[0])
            self.assertEqual((m.zmm[2] >> 32) & ((1 << 32) - 1), OLD[1])
            self.assertEqual((m.zmm[2] >> 64) & ((1 << 32) - 1), SRC[1])
            self.assertEqual(m.zmm[2] >> 96, pack(OLD) >> 96)
            # Only top lane set: it takes source dword 0, not 15.
            m = machine(mod, k={2: 0x8000}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 74, 137, 210]))
            self.assertEqual((m.zmm[2] >> 480) & ((1 << 32) - 1), SRC[0])
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
            m = machine(mod, k={2: 0x8000}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 202, 137, 210]))
            self.assertEqual(m.zmm[2], SRC[0] << 480)
if __name__ == "__main__": unittest.main()
