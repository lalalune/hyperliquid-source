import struct, sys, unittest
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
SRC = [32769, 65535, 4660, 65244, 32768, 255, 43690, 21845, 1, 32767, 49153, 3855, 61680, 4951, 9320, 39612, 57072, 4369, 8738, 13107, 17476, 26214, 30583, 34952, 39321, 48059, 52428, 56797, 61166, 258, 772, 65280]
OLD = [4369, 8738, 13107, 17476, 21845, 26214, 30583, 34952, 39321, 43690, 48059, 52428, 56797, 61166, 65535, 4368, 8737, 13106, 17475, 21844, 26213, 30582, 34951, 39320, 43689, 48058, 52427, 56796, 61165, 65534, 4367, 8736]
def model(old, mask, z, imm):
    out = []
    for lane in range(32):
        if mask >> lane & 1: out.append(0 if imm >= 16 else SRC[lane] >> imm)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 109, 74, 113, 209, 5], 2, ('x', 17), 82, 7), ([98, 177, 109, 202, 113, 209, 5], 2, ('x', 17), 90, 7), ([98, 145, 5, 207, 113, 215, 255], 15, ('x', 31), 4095, 7), ([98, 177, 125, 73, 113, 208, 0], 0, ('x', 16), 1, 7), ([98, 177, 53, 75, 113, 212, 15], 9, ('x', 20), 243, 7), ([98, 145, 61, 205, 113, 213, 16], 8, ('x', 29), 269, 7), ([98, 177, 69, 78, 113, 211, 1], 7, ('x', 19), 22, 7), ([98, 177, 101, 76, 113, 213, 8], 3, ('x', 21), 132, 7), ([98, 177, 29, 74, 113, 214, 127], 12, ('x', 22), 2034, 7), ([98, 177, 117, 73, 113, 209, 4], 1, ('x', 17), 65, 7), ([98, 145, 85, 73, 113, 208, 33], 5, ('x', 24), 529, 7), ([98, 177, 45, 79, 113, 208, 17], 10, ('x', 16), 279, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsrlw", ("x", a), b, 2, cc, size))
                base = [98, 177, 109, 74, 113, 209, 5]
                bad = []
                for idx, val in [(1, 49), (1, 241), (1, 161), (1, 178), (1, 179), (1, 176), (1, 185), (1, 181), (2, 237), (2, 105), (2, 108), (2, 110), (2, 111), (3, 10), (3, 42), (3, 106), (3, 90), (3, 66), (3, 72), (4, 114), (4, 112), (4, 0), (4, 255), (5, 241), (5, 225), (5, 193), (5, 177), (5, 113), (5, 249), (5, 233)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0, 1, 4, 5, 8, 15, 16, 17, 127, 255]:
                    for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x3C3C3C3C]:
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                        m.step(dec(mod, [98, 177, 109, 74, 113, 209, imm]))
                        self.assertEqual(m.zmm[2], model(OLD, mask, 0, imm), (imm, hex(mask)))
                        self.assertEqual(m.xmm[2], model(OLD, mask, 0, imm) & ((1 << 128) - 1))
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                        m.step(dec(mod, [98, 177, 109, 202, 113, 209, imm]))
                        self.assertEqual(m.zmm[2], model(OLD, mask, 1, imm), (imm, hex(mask)))
                m = machine(mod, k={7: 0xFFFFFFFF}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 145, 5, 207, 113, 215, 255]))
                self.assertEqual(m.zmm[15], 0)
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 177, 125, 73, 113, 208, 0]))
                self.assertEqual(m.zmm[0], model(OLD, 0x55555555, 0, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 177, 53, 75, 113, 212, 15]))
                self.assertEqual(m.zmm[9], model(OLD, 0xAAAAAAAA, 0, 15))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFFFFFF}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 109, 74, 113, 209, 1]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(8)]
            self.assertEqual(lanes, [0x4000, 0x7fff, 0x91a, 0x7f6e, 0x4000, 0x7f, 0x5555, 0x2aaa])
            for imm in [16, 17, 255]:
                m = machine(mod, k={2: 0xFFFFFFFF}, zmm={2: pack(OLD), 17: pack(SRC)})
                m.step(dec(mod, [98, 177, 109, 74, 113, 209, imm])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 109, 74, 113, 209, 5])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 109, 202, 113, 209, 5])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x80000000}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 109, 74, 113, 209, 8]))
            self.assertEqual(m.zmm[2], model(OLD, 0x80000000, 0, 8))
if __name__ == "__main__": unittest.main()
