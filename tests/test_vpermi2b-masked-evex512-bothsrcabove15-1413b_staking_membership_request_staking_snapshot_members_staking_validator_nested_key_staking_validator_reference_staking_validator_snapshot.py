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
OLD = [11, 48, 85, 122, 159, 196, 233, 14, 51, 88, 125, 162, 199, 236, 17, 54, 91, 128, 165, 202, 239, 20, 57, 94, 131, 168, 205, 242, 23, 60, 97, 134, 171, 208, 245, 26, 63, 100, 137, 174, 211, 248, 29, 66, 103, 140, 177, 214, 251, 32, 69, 106, 143, 180, 217, 254, 35, 72, 109, 146, 183, 220, 1, 38]
T1 = [165, 164, 167, 166, 161, 160, 163, 162, 173, 172, 175, 174, 169, 168, 171, 170, 181, 180, 183, 182, 177, 176, 179, 178, 189, 188, 191, 190, 185, 184, 187, 186, 133, 132, 135, 134, 129, 128, 131, 130, 141, 140, 143, 142, 137, 136, 139, 138, 149, 148, 151, 150, 145, 144, 147, 146, 157, 156, 159, 158, 153, 152, 155, 154]
T2 = [255, 252, 249, 246, 243, 240, 237, 234, 231, 228, 225, 222, 219, 216, 213, 210, 207, 204, 201, 198, 195, 192, 189, 186, 183, 180, 177, 174, 171, 168, 165, 162, 159, 156, 153, 150, 147, 144, 141, 138, 135, 132, 129, 126, 123, 120, 117, 114, 111, 108, 105, 102, 99, 96, 93, 90, 87, 84, 81, 78, 75, 72, 69, 66]
def model(t1, t2, old, mask, z):
    out = []
    for lane in range(64):
        if mask >> lane & 1:
            idx = old[lane]
            out.append((t2 if idx >> 6 & 1 else t1)[idx & 63])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 66, 117, 210], 2, ('x', 18), 274, 6), ([98, 178, 117, 194, 117, 210], 2, ('x', 18), 282, 6), ([98, 50, 5, 199, 117, 248], 15, ('x', 16), 511, 6), ([98, 146, 125, 65, 117, 199], 0, ('x', 31), 257, 6), ([98, 50, 53, 67, 117, 204], 9, ('x', 20), 403, 6), ([98, 18, 93, 197, 117, 197], 8, ('x', 29), 333, 6), ([98, 178, 29, 70, 117, 251], 7, ('x', 19), 454, 6), ([98, 178, 13, 68, 117, 221], 3, ('x', 21), 484, 6), ([98, 50, 101, 66, 117, 230], 12, ('x', 22), 306, 6), ([98, 178, 117, 65, 117, 201], 1, ('x', 17), 273, 6), ([98, 178, 125, 65, 117, 232], 5, ('x', 16), 257, 6), ([98, 18, 5, 71, 117, 215], 10, ('x', 31), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermi2b", ("x", a), b, 8, cc, size))
                base = [98, 178, 117, 66, 117, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 162), (1, 242), (1, 186), (1, 182), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 116), (4, 118), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 18446744073709551615, 12297829382473034410, 6148914691236517205, 9223372036854775809, 281470681808895, 1199038364791120855039, 81985529216486895]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(T1), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 117, 66, 117, 210]))
                    self.assertEqual(m.zmm[2], model(T1, T2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(T1, T2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(T1), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 117, 194, 117, 210]))
                    self.assertEqual(m.zmm[2], model(T1, T2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: (1 << 64) - 1}, zmm={15: pack(OLD), 31: pack(T1), 16: pack(T2)})
                m.step(dec(mod, [98, 50, 5, 199, 117, 248]))
                self.assertEqual(m.zmm[15], model(T1, T2, OLD, (1 << 64) - 1, 1))
                m = machine(mod, k={1: 0xFF00FF00FF00FF00}, zmm={0: pack(OLD), 16: pack(T1), 31: pack(T2)})
                m.step(dec(mod, [98, 146, 125, 65, 117, 199]))
                self.assertEqual(m.zmm[0], model(T1, T2, OLD, 0xFF00FF00FF00FF00, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={9: pack(OLD), 25: pack(T1), 20: pack(T2)})
                m.step(dec(mod, [98, 50, 53, 67, 117, 204]))
                self.assertEqual(m.zmm[9], model(T1, T2, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={1: (1 << 64) - 1}, zmm={1: pack(OLD), 17: pack(T1)})
                m.step(dec(mod, [98, 178, 117, 65, 117, 201]))
                self.assertEqual(m.zmm[1], model(T1, T1, OLD, (1 << 64) - 1, 0))
    def test_anchors(self):
        for mod in MODULES:
            # index 0 picks table1[0], 64 picks table2[0], 63 table1[63], 127 table2[63], 128 table1[0] (bit7 ignored), 192 table2[0]
            idx = [0, 64, 63, 127, 128, 192] + [0] * 58
            m = machine(mod, k={2: (1 << 64) - 1}, zmm={2: pack(idx), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 66, 117, 210]))
            got = [(m.zmm[2] >> (8 * i)) & 0xFF for i in range(6)]
            self.assertEqual(got, [T1[0], T2[0], T1[63], T2[63], T1[0], T2[0]])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 66, 117, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 194, 117, 210]))
            self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
