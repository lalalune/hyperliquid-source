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
IDX = [0, 31, 32, 63, 64, 127, 65535, 1, 30, 33, 62, 65, 96, 128, 255, 2, 29, 34, 61, 3, 28, 35, 60, 4, 27, 36, 59, 5, 26, 37, 31, 0]
TABLE = [8192, 8193, 8194, 8195, 8196, 8197, 8198, 8199, 8200, 8201, 8202, 8203, 8204, 8205, 8206, 8207, 8208, 8209, 8210, 8211, 8212, 8213, 8214, 8215, 8216, 8217, 8218, 8219, 8220, 8221, 8222, 8223]
OLD = [36864, 36865, 36866, 36867, 36868, 36869, 36870, 36871, 36872, 36873, 36874, 36875, 36876, 36877, 36878, 36879, 36880, 36881, 36882, 36883, 36884, 36885, 36886, 36887, 36888, 36889, 36890, 36891, 36892, 36893, 36894, 36895]
def model(table, idx, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1: out.append(table[idx[lane] & 31])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 66, 141, 210], 2, ('x', 18), 274, 6), ([98, 178, 245, 194, 141, 210], 2, ('x', 18), 282, 6), ([98, 18, 133, 199, 141, 255], 15, ('x', 31), 511, 6), ([98, 178, 253, 65, 141, 192], 0, ('x', 16), 257, 6), ([98, 50, 149, 67, 141, 204], 9, ('x', 20), 467, 6), ([98, 18, 221, 197, 141, 197], 8, ('x', 29), 333, 6), ([98, 178, 157, 70, 141, 251], 7, ('x', 19), 454, 6), ([98, 178, 141, 68, 141, 221], 3, ('x', 21), 484, 6), ([98, 50, 229, 66, 141, 230], 12, ('x', 22), 306, 6), ([98, 178, 245, 65, 141, 201], 1, ('x', 17), 273, 6), ([98, 146, 189, 69, 141, 232], 5, ('x', 24), 389, 6), ([98, 50, 133, 71, 141, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermw", ("x", a), b, 32, cc, size))
                base = [98, 178, 245, 66, 141, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 140), (4, 142), (4, 17), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 255, 4278255360, 305419896]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(IDX), 18: pack(TABLE)})
                    m.step(dec(mod, [98, 178, 245, 66, 141, 210]))
                    self.assertEqual(m.zmm[2], model(TABLE, IDX, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(TABLE, IDX, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(IDX), 18: pack(TABLE)})
                    m.step(dec(mod, [98, 178, 245, 194, 141, 210]))
                    self.assertEqual(m.zmm[2], model(TABLE, IDX, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: (1<<32)-1}, zmm={31: pack(TABLE)})
                m.step(dec(mod, [98, 18, 133, 199, 141, 255]))
                self.assertEqual(m.zmm[15], model(TABLE, TABLE, [0] * 32, (1<<32)-1, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={16: pack(TABLE)})
                m.step(dec(mod, [98, 178, 253, 65, 141, 192]))
                self.assertEqual(m.zmm[0], model(TABLE, TABLE, [0] * 32, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack(OLD), 29: pack(IDX), 20: pack(TABLE)})
                m.step(dec(mod, [98, 50, 149, 67, 141, 204]))
                self.assertEqual(m.zmm[9], model(TABLE, IDX, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: (1<<32)-1}, zmm={8: pack(OLD), 20: pack(IDX), 29: pack(TABLE)})
                m.step(dec(mod, [98, 18, 221, 197, 141, 197]))
                self.assertEqual(m.zmm[8], model(TABLE, IDX, OLD, (1<<32)-1, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAAAAAAAA}, zmm={2: pack(OLD), 17: pack(IDX), 18: pack(TABLE)})
            m.step(dec(mod, [98, 178, 245, 66, 141, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, 0x201F)
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFF, OLD[2])
            m = machine(mod, k={2: (1<<32)-1}, zmm={2: pack(OLD), 17: pack(IDX), 18: pack(TABLE)})
            m.step(dec(mod, [98, 178, 245, 66, 141, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, 0x2000)
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, 0x201F)
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFF, 0x2000)
            self.assertEqual((m.zmm[2] >> 48) & 0xFFFF, 0x201F)
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFF, 0x2000)
            self.assertEqual((m.zmm[2] >> 96) & 0xFFFF, 0x201F)
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, 0x2000)
            self.assertEqual(m.zmm[2], model(TABLE, IDX, OLD, (1<<32)-1, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(IDX), 18: pack(TABLE)})
            m.step(dec(mod, [98, 178, 245, 66, 141, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(IDX), 18: pack(TABLE)})
            m.step(dec(mod, [98, 178, 245, 194, 141, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1<<31}, zmm={2: pack(OLD), 17: pack(IDX), 18: pack(TABLE)})
            m.step(dec(mod, [98, 178, 245, 66, 141, 210]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, 0x2000)
            self.assertEqual(m.zmm[2] & ((1<<496)-1), pack(OLD) & ((1<<496)-1))
if __name__ == "__main__": unittest.main()
