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
INDEX = [0, 15, 16, 31, 32, 255, 17, 4294967295, 59, 66, 73, 80, 87, 94, 101, 108]
TABLE1 = [4096, 4097, 4098, 4099, 4100, 4101, 4102, 4103, 4104, 4105, 4106, 4107, 4108, 4109, 4110, 4111]
TABLE2 = [8192, 8195, 8198, 8201, 8204, 8207, 8210, 8213, 8216, 8219, 8222, 8225, 8228, 8231, 8234, 8237]
def model(index, t1, t2, mask, z):
    table = t1 + t2; out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(table[index[lane] & 31])
        elif z: out.append(0)
        else: out.append(t1[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 117, 66, 126, 210], 2, 18, 274), ([98, 178, 117, 194, 126, 210], 2, 18, 282), ([98, 18, 5, 199, 126, 255], 15, 31, 511), ([98, 178, 125, 65, 126, 192], 0, 16, 257), ([98, 50, 21, 67, 126, 204], 9, 20, 467), ([98, 18, 93, 197, 126, 197], 8, 29, 333), ([98, 178, 29, 70, 126, 251], 7, 19, 454), ([98, 178, 13, 68, 126, 221], 3, 21, 484), ([98, 50, 101, 66, 126, 230], 12, 22, 306), ([98, 178, 117, 65, 126, 201], 1, 17, 273), ([98, 146, 61, 65, 126, 232], 5, 24, 385), ([98, 50, 5, 71, 126, 208], 10, 16, 503)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2d", ("x", a), ("x", b), 16, cc, 6))
                base = [98, 178, 117, 66, 126, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 245), (2, 116), (2, 118), (2, 119), (2, 113), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 125), (4, 127), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x1234]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(TABLE1), 17: pack(INDEX), 18: pack(TABLE2)})
                    m.step(dec(mod, [98, 178, 117, 66, 126, 210]))
                    self.assertEqual(m.zmm[2], model(INDEX, TABLE1, TABLE2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(INDEX, TABLE1, TABLE2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(TABLE1), 17: pack(INDEX), 18: pack(TABLE2)})
                    m.step(dec(mod, [98, 178, 117, 194, 126, 210]))
                    self.assertEqual(m.zmm[2], model(INDEX, TABLE1, TABLE2, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={15: pack(TABLE1), 31: pack(INDEX)})
                m.step(dec(mod, [98, 18, 5, 199, 126, 255]))
                self.assertEqual(m.zmm[15], model(INDEX, TABLE1, INDEX, 0xFFFF, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(TABLE1), 16: pack(INDEX)})
                m.step(dec(mod, [98, 178, 125, 65, 126, 192]))
                self.assertEqual(m.zmm[0], model(INDEX, TABLE1, INDEX, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(TABLE1), 29: pack(INDEX), 20: pack(TABLE2)})
                m.step(dec(mod, [98, 50, 21, 67, 126, 204]))
                self.assertEqual(m.zmm[9], model(INDEX, TABLE1, TABLE2, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(TABLE1), 17: pack(INDEX), 18: pack(TABLE2)})
            m.step(dec(mod, [98, 178, 117, 66, 126, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, TABLE1[0])
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, TABLE1[15])
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFFFFFF, TABLE2[0])
            self.assertEqual((m.zmm[2] >> 96) & 0xFFFFFFFF, TABLE2[15])
            self.assertEqual((m.zmm[2] >> 128) & 0xFFFFFFFF, TABLE1[0])
            self.assertEqual(m.zmm[2], model(INDEX, TABLE1, TABLE2, 0xFFFF, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(TABLE1), 17: pack(INDEX), 18: pack(TABLE2)})
            m.step(dec(mod, [98, 178, 117, 66, 126, 210])); self.assertEqual(m.zmm[2], pack(TABLE1))
            m = machine(mod, k={2: 0}, zmm={2: pack(TABLE1), 17: pack(INDEX), 18: pack(TABLE2)})
            m.step(dec(mod, [98, 178, 117, 194, 126, 210])); self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
