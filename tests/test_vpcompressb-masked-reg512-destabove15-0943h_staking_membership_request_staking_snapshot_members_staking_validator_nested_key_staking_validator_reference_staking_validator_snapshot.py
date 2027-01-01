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
S1 = [7, 60, 113, 166, 219, 16, 69, 122, 175, 228, 25, 78, 131, 184, 237, 34, 87, 140, 193, 246, 43, 96, 149, 202, 255, 52, 105, 158, 211, 8, 61, 114, 167, 220, 17, 70, 123, 176, 229, 26, 79, 132, 185, 238, 35, 88, 141, 194, 247, 44, 97, 150, 203, 0, 53, 106, 159, 212, 9, 62, 115, 168, 221, 18]
S2 = [11, 48, 85, 122, 159, 196, 233, 14, 51, 88, 125, 162, 199, 236, 17, 54, 91, 128, 165, 202, 239, 20, 57, 94, 131, 168, 205, 242, 23, 60, 97, 134, 171, 208, 245, 26, 63, 100, 137, 174, 211, 248, 29, 66, 103, 140, 177, 214, 251, 32, 69, 106, 143, 180, 217, 254, 35, 72, 109, 146, 183, 220, 1, 38]
OLD = [160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223]
def model(src, old, mask, z):
    packed = [src[i] for i in range(64) if mask >> i & 1]
    out = packed + [0 if z else old[j] for j in range(len(packed), 64)]
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 125, 74, 99, 225], 17, ('x', 4), 2, 6), ([98, 178, 125, 202, 99, 225], 17, ('x', 4), 10, 6), ([98, 130, 125, 207, 99, 231], 31, ('x', 20), 15, 6), ([98, 178, 125, 73, 99, 192], 16, ('x', 0), 1, 6), ([98, 34, 125, 74, 99, 249], 17, ('x', 31), 2, 6), ([98, 130, 125, 75, 99, 192], 24, ('x', 16), 3, 6), ([98, 18, 125, 205, 99, 201], 25, ('x', 9), 13, 6), ([98, 162, 125, 78, 99, 204], 20, ('x', 17), 6, 6), ([98, 162, 125, 74, 99, 201], 17, ('x', 17), 2, 6), ([98, 2, 125, 76, 99, 230], 30, ('x', 28), 4, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcompressb", ("x", a), b, 64, cc, size))
                base = [98, 178, 125, 74, 99, 225]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 186), (1, 182), (2, 253), (2, 121), (2, 124), (2, 126), (2, 127), (2, 117), (2, 61), (2, 5), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 98), (4, 100), (4, 0), (4, 255), (5, 33), (5, 97), (5, 161)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 18446744073709551615, 12297829382473034410, 6148914691236517205, 9223372036854775809, 1085102592571150095, 9223372036854775809, 4294967295]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(S2)})
                    m.step(dec(mod, [98, 178, 125, 74, 99, 225]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(S2)})
                    m.step(dec(mod, [98, 178, 125, 202, 99, 225]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0b0b0b0b0b0b0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 125, 74, 99, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, 0xb0b0b0b0b0b0b0b0, 0))
                m = machine(mod, k={5: 0xc0c0c0c0c0c0c0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 18, 125, 205, 99, 201]))
                self.assertEqual(m.zmm[25], model(S2, OLD, 0xc0c0c0c0c0c0c0c0, 1))
                m = machine(mod, k={7: 0xf0f0f0f0f0f0f0f0}, zmm={31: pack(OLD), 20: pack(S1)})
                m.step(dec(mod, [98, 130, 125, 207, 99, 231]))
                self.assertEqual(m.zmm[31], model(S1, OLD, 0xf0f0f0f0f0f0f0f0, 1))
    def test_anchors(self):
        # mask bits 1,3,6 select source bytes 1,3,6 into dest 0,1,2;
        # merging keeps old dest bytes 3..63, zeroing clears them.
        src = [10, 20, 30, 40, 50, 60, 70] + [0] * 57
        for mod in MODULES:
            m = machine(mod, k={2: 0b1001010}, zmm={17: pack(OLD), 4: pack(src)})
            m.step(dec(mod, [98, 178, 125, 74, 99, 225]))
            self.assertEqual(m.zmm[17], pack([20, 40, 70] + OLD[3:]))
            m = machine(mod, k={2: 0b1001010}, zmm={17: pack(OLD), 4: pack(src)})
            m.step(dec(mod, [98, 178, 125, 202, 99, 225]))
            self.assertEqual(m.zmm[17], pack([20, 40, 70] + [0] * 61))
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 4: pack(src)})
            m.step(dec(mod, [98, 178, 125, 74, 99, 225]))
            self.assertEqual(m.zmm[17], pack(OLD))
if __name__ == "__main__": unittest.main()
