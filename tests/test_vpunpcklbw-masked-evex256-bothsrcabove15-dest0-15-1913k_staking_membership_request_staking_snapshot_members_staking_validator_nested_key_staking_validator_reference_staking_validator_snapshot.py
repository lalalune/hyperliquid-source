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
OLD = [64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95]
TABLE = [128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159]
IDX = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]
def model(idx, table, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            q, r = divmod(lane, 16)
            out.append((idx if r % 2 == 0 else table)[16 * q + r // 2])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg256BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 34, 96, 210], 2, ('x', 18), 274, 6), ([98, 177, 117, 162, 96, 210], 2, ('x', 18), 282, 6), ([98, 17, 5, 167, 96, 255], 15, ('x', 31), 511, 6), ([98, 177, 125, 33, 96, 192], 0, ('x', 16), 257, 6), ([98, 49, 21, 35, 96, 204], 9, ('x', 20), 467, 6), ([98, 17, 93, 165, 96, 197], 8, ('x', 29), 333, 6), ([98, 177, 29, 38, 96, 251], 7, ('x', 19), 454, 6), ([98, 177, 13, 36, 96, 221], 3, ('x', 21), 484, 6), ([98, 49, 101, 34, 96, 230], 12, ('x', 22), 306, 6), ([98, 177, 117, 33, 96, 201], 1, ('x', 17), 273, 6), ([98, 145, 61, 33, 96, 232], 5, ('x', 24), 385, 6), ([98, 49, 5, 39, 96, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpunpcklbw", ("x", a), b, 32, cc, size))
                base = [98, 177, 117, 34, 96, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 97), (4, 98), (4, 108), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2576980377, 858993459, 1103806595071, 1717986918]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 256), 17: pack(IDX), 18: pack(TABLE)})
                    m.step(dec(mod, [98, 177, 117, 34, 96, 210]))
                    self.assertEqual(m.zmm[2], model(IDX, TABLE, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(IDX, TABLE, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(IDX), 18: pack(TABLE)})
                    m.step(dec(mod, [98, 177, 117, 162, 96, 210]))
                    self.assertEqual(m.zmm[2], model(IDX, TABLE, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFFFFFF}, zmm={15: pack(OLD), 31: pack(IDX)})
                m.step(dec(mod, [98, 17, 5, 167, 96, 255]))
                # src1 and src2 both ymm31 here
                self.assertEqual(m.zmm[15], model(IDX, IDX, OLD, 0xFFFFFFFF, 1))
                m = machine(mod, k={1: 0xC3C3C3C3}, zmm={0: pack(OLD), 16: pack(IDX)})
                m.step(dec(mod, [98, 177, 125, 33, 96, 192]))
                self.assertEqual(m.zmm[0], model(IDX, IDX, OLD, 0xC3C3C3C3, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack(OLD), 29: pack(IDX), 20: pack(TABLE)})
                m.step(dec(mod, [98, 49, 21, 35, 96, 204]))
                self.assertEqual(m.zmm[9], model(IDX, TABLE, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: 0xFFFFFFFF}, zmm={8: pack(OLD), 20: pack(IDX), 29: pack(TABLE)})
                m.step(dec(mod, [98, 17, 93, 165, 96, 197]))
                self.assertEqual(m.zmm[8], model(IDX, TABLE, OLD, 0xFFFFFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFFFFFF}, zmm={2: pack(OLD), 17: pack(IDX), 18: pack(TABLE)})
            m.step(dec(mod, [98, 177, 117, 34, 96, 210]))
            self.assertEqual(m.zmm[2] & 0xFF, IDX[0])
            self.assertEqual((m.zmm[2] >> 8) & 0xFF, TABLE[0])
            self.assertEqual((m.zmm[2] >> 112) & 0xFF, IDX[7])
            self.assertEqual((m.zmm[2] >> 120) & 0xFF, TABLE[7])
            self.assertEqual((m.zmm[2] >> 128) & 0xFF, IDX[16])
            self.assertEqual((m.zmm[2] >> 136) & 0xFF, TABLE[16])
            self.assertEqual((m.zmm[2] >> 240) & 0xFF, IDX[23])
            self.assertEqual((m.zmm[2] >> 248) & 0xFF, TABLE[23])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(IDX), 18: pack(TABLE)})
            m.step(dec(mod, [98, 177, 117, 34, 96, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(IDX), 18: pack(TABLE)})
            m.step(dec(mod, [98, 177, 117, 162, 96, 210]))
            self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
