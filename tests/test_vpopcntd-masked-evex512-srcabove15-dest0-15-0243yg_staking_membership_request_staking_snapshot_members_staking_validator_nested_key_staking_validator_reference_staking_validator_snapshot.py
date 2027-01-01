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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
SRC = [0, 1, 4294967295, 2147483648, 1431655765, 2863311530, 305419896, 4278255360, 252645135, 3, 7, 2147483649, 2147483647, 65535, 4294901760, 16843009]
OLD = [2684354560, 2684354561, 2684354562, 2684354563, 2684354564, 2684354565, 2684354566, 2684354567, 2684354568, 2684354569, 2684354570, 2684354571, 2684354572, 2684354573, 2684354574, 2684354575]
def model(src, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(bin(src[lane]).count("1"))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15Dest0_15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 125, 75, 85, 209], 2, ('x', 17), 3, 6), ([98, 178, 125, 203, 85, 209], 2, ('x', 17), 11, 6), ([98, 178, 125, 73, 85, 192], 0, ('x', 16), 1, 6), ([98, 18, 125, 79, 85, 255], 15, ('x', 31), 7, 6), ([98, 18, 125, 207, 85, 255], 15, ('x', 31), 15, 6), ([98, 146, 125, 74, 85, 237], 5, ('x', 29), 2, 6), ([98, 178, 125, 77, 85, 252], 7, ('x', 20), 5, 6), ([98, 146, 125, 78, 85, 200], 1, ('x', 24), 6, 6), ([98, 50, 125, 73, 85, 248], 15, ('x', 16), 1, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpopcntd", ("x", a), b, 4, cc, size))
                base = [98, 178, 125, 75, 85, 209]
                bad = []
                for idx, val in [(1, 242), (1, 162), (1, 177), (1, 179), (1, 186), (1, 182), (2, 253), (2, 124), (2, 126), (2, 127), (2, 117), (2, 121), (3, 72), (3, 43), (3, 11), (3, 107), (3, 91), (3, 67), (4, 84), (4, 86), (4, 0), (5, 145), (5, 81), (5, 17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x1234]:
                    m = machine(mod, k={3: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 178, 125, 75, 85, 209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 178, 125, 203, 85, 209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 65535}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 18, 125, 207, 85, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 65535, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 178, 125, 73, 85, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x5555, 0))
                m = machine(mod, k={2: 0xAAAA}, zmm={5: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 146, 125, 74, 85, 237]))
                self.assertEqual(m.zmm[5], model(SRC, OLD, 0xAAAA, 0))
                m = machine(mod, k={6: 0x0F0F}, zmm={1: pack(OLD), 24: pack(SRC)})
                m.step(dec(mod, [98, 146, 125, 78, 85, 200]))
                self.assertEqual(m.zmm[1], model(SRC, OLD, 0x0F0F, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: 65535}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 75, 85, 209]))
            self.assertEqual(m.zmm[2], pack([bin(v).count("1") for v in SRC]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, 0)
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFFFFFF, 32)
            self.assertEqual((m.zmm[2] >> 128) & 0xFFFFFFFF, 16)
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 75, 85, 209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 203, 85, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={3: 32768}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 75, 85, 209]))
            self.assertEqual(m.zmm[2] >> 480, bin(SRC[15]).count("1"))
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
            m = machine(mod, k={3: 32768}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 203, 85, 209]))
            self.assertEqual(m.zmm[2], bin(SRC[15]).count("1") << 480)
if __name__ == "__main__": unittest.main()
