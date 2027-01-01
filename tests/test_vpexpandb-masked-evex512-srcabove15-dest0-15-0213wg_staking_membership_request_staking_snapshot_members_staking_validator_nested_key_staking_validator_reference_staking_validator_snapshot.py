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
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
SRC = [11, 48, 85, 122, 159, 196, 233, 14, 51, 88, 125, 162, 199, 236, 17, 54, 91, 128, 165, 202, 239, 20, 57, 94, 131, 168, 205, 242, 23, 60, 97, 134, 171, 208, 245, 26, 63, 100, 137, 174, 211, 248, 29, 66, 103, 140, 177, 214, 251, 32, 69, 106, 143, 180, 217, 254, 35, 72, 109, 146, 183, 220, 1, 38]
OLD = [7, 60, 113, 166, 219, 16, 69, 122, 175, 228, 25, 78, 131, 184, 237, 34, 87, 140, 193, 246, 43, 96, 149, 202, 255, 52, 105, 158, 211, 8, 61, 114, 167, 220, 17, 70, 123, 176, 229, 26, 79, 132, 185, 238, 35, 88, 141, 194, 247, 44, 97, 150, 203, 0, 53, 106, 159, 212, 9, 62, 115, 168, 221, 18]
def model(src, old, mask, z):
    out = []; idx = 0
    for lane in range(64):
        if mask >> lane & 1:
            out.append(src[idx]); idx += 1
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15Dest0To15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 125, 74, 98, 210], 2, 18, 2), ([98, 178, 125, 202, 98, 210], 2, 18, 10), ([98, 18, 125, 207, 98, 255], 15, 31, 15), ([98, 178, 125, 73, 98, 192], 0, 16, 1), ([98, 50, 125, 75, 98, 204], 9, 20, 3), ([98, 18, 125, 205, 98, 197], 8, 29, 13), ([98, 178, 125, 78, 98, 251], 7, 19, 6), ([98, 178, 125, 76, 98, 221], 3, 21, 4), ([98, 50, 125, 74, 98, 230], 12, 22, 2), ([98, 178, 125, 73, 98, 201], 1, 17, 1), ([98, 146, 125, 73, 98, 232], 5, 24, 1), ([98, 50, 125, 79, 98, 208], 10, 16, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpexpandb", ("x", a), ("x", b), 1, cc, 6))
                base = [98, 178, 125, 74, 98, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (2, 124), (2, 126), (2, 127), (2, 253), (2, 117), (2, 121), (3, 72), (3, 8), (3, 40), (3, 104), (3, 90), (3, 66), (4, 99), (4, 97), (4, 137), (5, 82), (5, 18), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, (1 << 64) - 1, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 1, 1 << 63, 0x0123456789ABCDEF, 0xFF00FF00FF00FF00, 0xF0F0F0F0F0F0F0F0]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, [98, 178, 125, 74, 98, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, [98, 178, 125, 202, 98, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: (1 << 64) - 1}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 18, 125, 207, 98, 255]))
                self.assertEqual(m.zmm[15], pack(SRC))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 178, 125, 73, 98, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 50, 125, 75, 98, 204]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 18, 125, 205, 98, 197]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 0xFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: (1 << 64) - 1}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 74, 98, 210])); self.assertEqual(m.zmm[2], pack(SRC))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 74, 98, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 202, 98, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 63}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 74, 98, 210]))
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, SRC[0])
            self.assertEqual(m.zmm[2] & ((1 << 504) - 1), pack(OLD) & ((1 << 504) - 1))
            m = machine(mod, k={2: 0b101}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 74, 98, 210]))
            self.assertEqual(m.zmm[2] & 0xFF, SRC[0])
            self.assertEqual((m.zmm[2] >> 8) & 0xFF, OLD[1])
            self.assertEqual((m.zmm[2] >> 16) & 0xFF, SRC[1])
if __name__ == "__main__": unittest.main()
