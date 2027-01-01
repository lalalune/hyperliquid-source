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
SRC = [1152921504606846977, 2305843009213693954, 3458764513820540931, 4611686018427387908, 5764607523034234885, 6917529027641081862, 8070450532247928839, 9223372036854775816]
OLD = [1229782938247303441, 2459565876494606882, 3689348814741910323, 4919131752989213764, 6148914691236517205, 7378697629483820646, 8608480567731124087, 9838263505978427528]
def model(src, old, mask, z):
    out = []; nxt = 0
    for lane in range(8):
        if mask >> lane & 1:
            out.append(src[nxt]); nxt += 1
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15Dest0To15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 253, 74, 137, 210], 2, 18, 2), ([98, 178, 253, 202, 137, 210], 2, 18, 10), ([98, 18, 253, 207, 137, 255], 15, 31, 15), ([98, 178, 253, 73, 137, 192], 0, 16, 1), ([98, 50, 253, 75, 137, 204], 9, 20, 3), ([98, 18, 253, 205, 137, 197], 8, 29, 13), ([98, 178, 253, 78, 137, 251], 7, 19, 6), ([98, 178, 253, 76, 137, 221], 3, 21, 4), ([98, 50, 253, 202, 137, 230], 12, 22, 10), ([98, 178, 253, 73, 137, 201], 1, 17, 1), ([98, 146, 253, 79, 137, 232], 5, 24, 7), ([98, 50, 253, 75, 137, 208], 10, 16, 3)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpexpandq", ("x", a), ("x", b), 8, cc, 6))
                base = [98, 178, 253, 74, 137, 210]
                bad = []
                for idx, val in [(1, 242), (1, 162), (1, 177), (1, 179), (1, 186), (2, 125), (2, 245), (2, 251), (2, 252), (2, 254), (2, 255), (3, 72), (3, 10), (3, 26), (3, 106), (3, 82), (3, 66), (4, 136), (4, 138), (4, 0), (4, 255), (5, 146), (5, 82), (5, 18)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C, 0x80, 1]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, [98, 178, 253, 74, 137, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, [98, 178, 253, 202, 137, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 255}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 18, 253, 207, 137, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 255, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 178, 253, 73, 137, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 50, 253, 75, 137, 204]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAA, 0))
                m = machine(mod, k={5: 0x81}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 18, 253, 205, 137, 197]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 0x81, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 74, 137, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 202, 137, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 74, 137, 210])); self.assertEqual(m.zmm[2], pack(SRC))
            m = machine(mod, k={2: 0xAA}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 74, 137, 210]))
            self.assertEqual([(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)], [OLD[0], SRC[0], OLD[2], SRC[1], OLD[4], SRC[2], OLD[6], SRC[3]])
            m = machine(mod, k={2: 0x80}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 74, 137, 210]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), SRC[0])
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
            m = machine(mod, k={2: 0x81}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 202, 137, 210]))
            self.assertEqual([(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)], [SRC[0], 0, 0, 0, 0, 0, 0, SRC[1]])
if __name__ == "__main__": unittest.main()
