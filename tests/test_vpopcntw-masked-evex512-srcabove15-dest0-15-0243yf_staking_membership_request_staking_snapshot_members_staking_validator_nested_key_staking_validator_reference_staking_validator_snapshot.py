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
SRC = [4660, 45163, 20130, 60633, 35600, 10567, 51070, 26037, 1004, 41507, 16474, 56977, 31944, 6911, 47414, 22381, 62884, 37851, 12818, 53321, 28288, 3255, 43758, 18725, 59228, 34195, 9162, 49665, 24632, 65135, 40102, 15069]
OLD = [40960, 40961, 40962, 40963, 40964, 40965, 40966, 40967, 40968, 40969, 40970, 40971, 40972, 40973, 40974, 40975, 40976, 40977, 40978, 40979, 40980, 40981, 40982, 40983, 40984, 40985, 40986, 40987, 40988, 40989, 40990, 40991]
def model(src, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1: out.append(bin(src[lane] & 0xFFFF).count("1"))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15Dest0_15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 253, 75, 84, 209], 2, ('x', 17), 3, 6), ([98, 178, 253, 203, 84, 209], 2, ('x', 17), 11, 6), ([98, 18, 253, 79, 84, 255], 15, ('x', 31), 7, 6), ([98, 178, 253, 73, 84, 192], 0, ('x', 16), 1, 6), ([98, 146, 253, 74, 84, 200], 1, ('x', 24), 2, 6), ([98, 50, 253, 76, 84, 196], 8, ('x', 20), 4, 6), ([98, 18, 253, 205, 84, 205], 9, ('x', 29), 13, 6), ([98, 178, 253, 78, 84, 251], 7, ('x', 19), 6, 6), ([98, 178, 253, 204, 84, 221], 3, ('x', 21), 12, 6), ([98, 50, 253, 74, 84, 230], 12, ('x', 22), 2, 6), ([98, 146, 253, 73, 84, 232], 5, ('x', 24), 1, 6), ([98, 50, 253, 79, 84, 208], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpopcntw", ("x", a), b, 2, cc, size))
                base = [98, 178, 253, 75, 84, 209]
                bad = []
                for idx, val in [(1, 162), (1, 242), (1, 177), (1, 179), (1, 176), (1, 186), (1, 182), (2, 125), (2, 245), (2, 249), (2, 252), (2, 254), (2, 255), (3, 72), (3, 11), (3, 107), (3, 91), (3, 67), (4, 83), (4, 85), (4, 0), (5, 145), (5, 81), (5, 17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x12345678]:
                    m = machine(mod, k={3: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 178, 253, 75, 84, 209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 178, 253, 203, 84, 209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFFFFFF}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 18, 253, 79, 84, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 0xFFFFFFFF, 0))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 178, 253, 73, 84, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x55555555, 0))
                m = machine(mod, k={4: 0xAAAAAAAA}, zmm={8: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 50, 253, 76, 84, 196]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: 0x0F0F0F0F}, zmm={9: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 18, 253, 205, 84, 205]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0x0F0F0F0F, 1))
    def test_anchors(self):
        for mod in MODULES:
            full = 0xFFFFFFFF
            m = machine(mod, k={3: full}, zmm={2: pack(OLD), 17: pack([0] * 32)})
            m.step(dec(mod, [98, 178, 253, 75, 84, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={3: full}, zmm={2: pack(OLD), 17: pack([0xFFFF] * 32)})
            m.step(dec(mod, [98, 178, 253, 75, 84, 209])); self.assertEqual(m.zmm[2], pack([16] * 32))
            m = machine(mod, k={3: full}, zmm={2: pack(OLD), 17: pack([0x8001] * 32)})
            m.step(dec(mod, [98, 178, 253, 75, 84, 209])); self.assertEqual(m.zmm[2], pack([2] * 32))
            m = machine(mod, k={3: full}, zmm={2: pack(OLD), 17: pack([0x00FF] * 32)})
            m.step(dec(mod, [98, 178, 253, 75, 84, 209])); self.assertEqual(m.zmm[2], pack([8] * 32))
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 75, 84, 209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 203, 84, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={3: 1 << 31}, zmm={2: pack(OLD), 17: pack([0xFFFF] * 32)})
            m.step(dec(mod, [98, 178, 253, 75, 84, 209]))
            self.assertEqual(m.zmm[2] >> (16 * 31), 16)
            self.assertEqual(m.zmm[2] & ((1 << (16 * 31)) - 1), pack(OLD) & ((1 << (16 * 31)) - 1))
            m = machine(mod, k={3: 1 << 31}, zmm={2: pack(OLD), 17: pack([0xFFFF] * 32)})
            m.step(dec(mod, [98, 178, 253, 203, 84, 209]))
            self.assertEqual(m.zmm[2], 16 << (16 * 31))
if __name__ == "__main__": unittest.main()
