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
SRC = [0, 255, 128, 127, 170, 85, 1, 254, 0, 255, 128, 127, 170, 85, 1, 254, 0, 255, 128, 127, 170, 85, 1, 254, 0, 255, 128, 127, 170, 85, 1, 254, 0, 255, 128, 127, 170, 85, 1, 254, 0, 255, 128, 127, 170, 85, 1, 254, 0, 255, 128, 127, 170, 85, 1, 254, 0, 255, 128, 127, 170, 85, 1, 254]
OLD = [160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223]
def model(src, old, writemask, z):
    out = 0
    for lane in range(64):
        if (writemask >> lane) & 1:
            lane_val = bin(src[lane]).count("1")
        elif z:
            lane_val = 0
        else:
            lane_val = old[lane]
        out |= lane_val << (8 * lane)
    return out
class MaskedReg512SrcAbove15Dest015(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 125, 75, 84, 209], 2, ('x', 17), 3, 6), ([98, 178, 125, 203, 84, 209], 2, ('x', 17), 11, 6), ([98, 178, 125, 73, 84, 192], 0, ('x', 16), 1, 6), ([98, 18, 125, 79, 84, 255], 15, ('x', 31), 7, 6), ([98, 18, 125, 207, 84, 255], 15, ('x', 31), 15, 6), ([98, 18, 125, 77, 84, 192], 8, ('x', 24), 5, 6), ([98, 178, 125, 74, 84, 255], 7, ('x', 23), 2, 6), ([98, 178, 125, 78, 84, 218], 3, ('x', 18), 6, 6), ([98, 18, 125, 76, 84, 229], 12, ('x', 29), 4, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpopcntb", ("x", a), b, 1, cc, size))
                base = [98, 178, 125, 75, 84, 209]
                bad = []
                for idx, val in [(1, 242), (1, 162), (1, 177), (1, 179), (1, 186), (1, 182), (2, 253), (2, 117), (2, 121), (2, 124), (2, 126), (3, 72), (3, 11), (3, 27), (3, 107), (3, 91), (3, 67), (4, 83), (4, 85), (4, 0), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, (1 << 64) - 1, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0x8000000000000001, 0x00000000FFFFFFFF, 0xFFFFFFFF00000000, 0x3C3C3C3C3C3C3C3C]:
                    for raw, z in [([98, 178, 125, 75, 84, 209], 0), ([98, 178, 125, 203, 84, 209], 1)]:
                        m = machine(mod, k={3: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[2], model(SRC, OLD, mask, z), (hex(mask), z))
                        self.assertEqual(m.xmm[2], model(SRC, OLD, mask, z) & ((1 << 128) - 1))
                        self.assertEqual(m.k[3], mask)
                m = machine(mod, k={1: (1 << 64) - 1}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 178, 125, 73, 84, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, (1 << 64) - 1, 0))
                m = machine(mod, k={7: 0xAAAAAAAAAAAAAAAA}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 18, 125, 207, 84, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 0xAAAAAAAAAAAAAAAA, 1))
                m = machine(mod, k={5: 0x5555555555555555}, zmm={8: pack(OLD), 24: pack(SRC)})
                m.step(dec(mod, [98, 18, 125, 77, 84, 192]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 0x5555555555555555, 0))
    def test_anchors(self):
        for mod in MODULES:
            full = (1 << 64) - 1
            for src_byte, expected in [(0x00, 0), (0xFF, 8), (0x80, 1), (0x7F, 7), (0xAA, 4), (0x01, 1)]:
                m = machine(mod, k={3: full}, zmm={2: pack(OLD), 17: pack([src_byte] * 64)})
                m.step(dec(mod, [98, 178, 125, 75, 84, 209]))
                self.assertEqual(m.zmm[2], pack([expected] * 64), hex(src_byte))
            # writemask 0 merging keeps old dest; {z} zeroes it
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack([0xFF] * 64)})
            m.step(dec(mod, [98, 178, 125, 75, 84, 209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack([0xFF] * 64)})
            m.step(dec(mod, [98, 178, 125, 203, 84, 209])); self.assertEqual(m.zmm[2], 0)
            # top-bit writemask touches only byte 63
            m = machine(mod, k={3: 1 << 63}, zmm={2: pack(OLD), 17: pack([0xFF] * 64)})
            m.step(dec(mod, [98, 178, 125, 203, 84, 209]))
            self.assertEqual(m.zmm[2], 8 << (8 * 63))
            self.assertEqual(model(SRC, OLD, full, 0) & 0xFFFFFFFFFFFFFFFF, 0x0701040407010800)
if __name__ == "__main__": unittest.main()
