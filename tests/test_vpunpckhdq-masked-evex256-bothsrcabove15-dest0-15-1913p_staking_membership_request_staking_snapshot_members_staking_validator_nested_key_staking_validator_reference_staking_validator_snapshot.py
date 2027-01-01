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
OLD = [218103808, 218103809, 218103810, 218103811, 218103812, 218103813, 218103814, 218103815]
TABLE = [2952790016, 2952790017, 2952790018, 2952790019, 2952790020, 2952790021, 2952790022, 2952790023]
IDX = [2684354560, 2684354561, 2684354562, 2684354563, 2684354564, 2684354565, 2684354566, 2684354567]
def model(idx, table, old, mask, z):
    out = []
    picks = [(idx, 2), (table, 2), (idx, 3), (table, 3), (idx, 6), (table, 6), (idx, 7), (table, 7)]
    for lane in range(8):
        if mask >> lane & 1: out.append(picks[lane][0][picks[lane][1]])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg256BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 34, 106, 210], 2, ('x', 18), 274, 6), ([98, 177, 117, 162, 106, 210], 2, ('x', 18), 282, 6), ([98, 17, 5, 167, 106, 255], 15, ('x', 31), 511, 6), ([98, 177, 125, 33, 106, 192], 0, ('x', 16), 257, 6), ([98, 49, 21, 35, 106, 204], 9, ('x', 20), 467, 6), ([98, 17, 93, 165, 106, 197], 8, ('x', 29), 333, 6), ([98, 177, 29, 38, 106, 251], 7, ('x', 19), 454, 6), ([98, 177, 13, 36, 106, 221], 3, ('x', 21), 484, 6), ([98, 49, 101, 34, 106, 230], 12, ('x', 22), 306, 6), ([98, 177, 117, 33, 106, 201], 1, ('x', 17), 273, 6), ([98, 145, 61, 33, 106, 232], 5, ('x', 24), 385, 6), ([98, 49, 5, 39, 106, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpunpckhdq", ("x", a), b, 32, cc, size))
                base = [98, 177, 117, 34, 106, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 98), (4, 105), (4, 108), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 153, 51, 1048831, 102]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 256), 17: pack(IDX), 18: pack(TABLE)})
                    m.step(dec(mod, [98, 177, 117, 34, 106, 210]))
                    self.assertEqual(m.zmm[2], model(IDX, TABLE, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(IDX, TABLE, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(IDX), 18: pack(TABLE)})
                    m.step(dec(mod, [98, 177, 117, 162, 106, 210]))
                    self.assertEqual(m.zmm[2], model(IDX, TABLE, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(OLD), 31: pack(IDX)})
                m.step(dec(mod, [98, 17, 5, 167, 106, 255]))
                # source1 and source2 both ymm31 here
                self.assertEqual(m.zmm[15], model(IDX, IDX, OLD, 0xFF, 1))
                m = machine(mod, k={1: 0xC3}, zmm={0: pack(OLD), 16: pack(IDX)})
                m.step(dec(mod, [98, 177, 125, 33, 106, 192]))
                self.assertEqual(m.zmm[0], model(IDX, IDX, OLD, 0xC3, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 29: pack(IDX), 20: pack(TABLE)})
                m.step(dec(mod, [98, 49, 21, 35, 106, 204]))
                self.assertEqual(m.zmm[9], model(IDX, TABLE, OLD, 0xAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={8: pack(OLD), 20: pack(IDX), 29: pack(TABLE)})
                m.step(dec(mod, [98, 17, 93, 165, 106, 197]))
                self.assertEqual(m.zmm[8], model(IDX, TABLE, OLD, 0xFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(IDX), 18: pack(TABLE)})
            m.step(dec(mod, [98, 177, 117, 34, 106, 210]))
            got = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(8)]
            self.assertEqual(got, [IDX[2], TABLE[2], IDX[3], TABLE[3], IDX[6], TABLE[6], IDX[7], TABLE[7]])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD) | (0xFF << 256), 17: pack(IDX), 18: pack(TABLE)})
            m.step(dec(mod, [98, 177, 117, 34, 106, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(IDX), 18: pack(TABLE)})
            m.step(dec(mod, [98, 177, 117, 162, 106, 210]))
            self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
