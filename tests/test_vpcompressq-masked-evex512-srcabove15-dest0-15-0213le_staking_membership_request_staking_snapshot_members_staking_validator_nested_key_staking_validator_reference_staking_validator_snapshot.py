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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC = [1152921504606846976, 2305843009213693953, 3458764513820540930, 4611686018427387907, 5764607523034234884, 6917529027641081861, 8070450532247928838, 9223372036854775815]
OLD = [1229782938247303441, 2459565876494606882, 3689348814741910323, 4919131752989213764, 6148914691236517205, 7378697629483820646, 8608480567731124087, 9838263505978427528]
def model(src, old, mask, z):
    picked = [src[lane] for lane in range(8) if mask >> lane & 1]
    out = []
    for lane in range(8):
        if lane < len(picked): out.append(picked[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15Dest0To15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 253, 74, 139, 210], 2, ('x', 18), 2, 6), ([98, 226, 253, 202, 139, 210], 2, ('x', 18), 10, 6), ([98, 66, 253, 207, 139, 255], 15, ('x', 31), 15, 6), ([98, 226, 253, 73, 139, 192], 0, ('x', 16), 1, 6), ([98, 194, 253, 75, 139, 225], 9, ('x', 20), 3, 6), ([98, 66, 253, 205, 139, 232], 8, ('x', 29), 13, 6), ([98, 226, 253, 78, 139, 223], 7, ('x', 19), 6, 6), ([98, 226, 253, 76, 139, 235], 3, ('x', 21), 4, 6), ([98, 194, 253, 74, 139, 244], 12, ('x', 22), 2, 6), ([98, 226, 253, 73, 139, 201], 1, ('x', 17), 1, 6), ([98, 98, 253, 73, 139, 197], 5, ('x', 24), 1, 6), ([98, 194, 253, 79, 139, 194], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcompressq", ("x", a), b, 8, cc, size))
                base = [98, 226, 253, 74, 139, 210]
                bad = []
                for idx, val in [(1, 162), (1, 242), (1, 225), (1, 227), (1, 224), (1, 230), (1, 234), (2, 125), (2, 245), (2, 249), (2, 252), (2, 254), (2, 255), (3, 10), (3, 42), (3, 106), (3, 90), (3, 66), (3, 72), (4, 138), (4, 140), (4, 0), (4, 255), (5, 82), (5, 18), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF2] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C, 0x80, 1]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, [98, 226, 253, 74, 139, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, [98, 226, 253, 202, 139, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xAA}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 66, 253, 207, 139, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 0xAA, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 226, 253, 73, 139, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x55, 0))
                m = machine(mod, k={3: 0x81}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 194, 253, 75, 139, 225]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0x81, 0))
                m = machine(mod, k={5: 255}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 66, 253, 205, 139, 232]))
                self.assertEqual(m.zmm[8], pack(SRC))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 226, 253, 74, 139, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 226, 253, 202, 139, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 226, 253, 74, 139, 210])); self.assertEqual(m.zmm[2], pack(SRC))
            m = machine(mod, k={2: 0x80}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 226, 253, 74, 139, 210]))
            self.assertEqual(m.zmm[2] & ((1 << 64) - 1), SRC[7])
            self.assertEqual(m.zmm[2] >> 64, pack(OLD) >> 64)
            m = machine(mod, k={2: 0x81}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 226, 253, 202, 139, 210]))
            self.assertEqual(m.zmm[2], SRC[0] | (SRC[7] << 64))
            m = machine(mod, k={2: 0xAA}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 226, 253, 74, 139, 210]))
            self.assertEqual(m.zmm[2], model(SRC, OLD, 0xAA, 0))
            self.assertEqual(m.zmm[2] & ((1 << 256) - 1), pack([SRC[1], SRC[3], SRC[5], SRC[7]]))
if __name__ == "__main__": unittest.main()
