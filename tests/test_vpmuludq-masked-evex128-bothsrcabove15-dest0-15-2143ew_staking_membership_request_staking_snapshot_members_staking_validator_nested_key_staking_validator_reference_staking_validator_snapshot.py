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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC1 = [16045690985392373759, 1311768464867786752]
SRC2 = [14627333964952502274, 11068046445943717887]
OLD = [12297829382473034410, 13527612320720337851]
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(2):
        if mask >> lane & 1: out.append((src1[lane] & 0xFFFFFFFF) * (src2[lane] & 0xFFFFFFFF))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg128BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 245, 2, 244, 210], 2, ('x', 18), 274, 6), ([98, 177, 245, 130, 244, 210], 2, ('x', 18), 282, 6), ([98, 17, 133, 135, 244, 255], 15, ('x', 31), 511, 6), ([98, 177, 253, 1, 244, 192], 0, ('x', 16), 257, 6), ([98, 49, 149, 3, 244, 204], 9, ('x', 20), 467, 6), ([98, 17, 221, 133, 244, 197], 8, ('x', 29), 333, 6), ([98, 177, 157, 6, 244, 251], 7, ('x', 19), 454, 6), ([98, 177, 141, 4, 244, 221], 3, ('x', 21), 484, 6), ([98, 49, 229, 2, 244, 230], 12, ('x', 22), 306, 6), ([98, 177, 245, 1, 244, 201], 1, ('x', 17), 273, 6), ([98, 145, 189, 1, 244, 232], 5, ('x', 24), 385, 6), ([98, 49, 133, 7, 244, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmuludq", ("x", a), b, 16, cc, size))
                base = [98, 177, 245, 2, 244, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 34), (3, 66), (3, 98), (3, 0), (3, 18), (3, 10), (4, 243), (4, 108), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 1, 2, 3, 1048579, 21845]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 128), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 245, 2, 244, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 128), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 245, 130, 244, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 3}, zmm={31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 133, 135, 244, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 3, 1))
                m = machine(mod, k={1: 2}, zmm={16: pack(SRC2)})
                m.step(dec(mod, [98, 177, 253, 1, 244, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, [0, 0], 2, 0))
                m = machine(mod, k={3: 1}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 149, 3, 244, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, [0, 0], 1, 0))
                m = machine(mod, k={5: 3}, zmm={20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 17, 221, 133, 244, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 3, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 2}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 2, 244, 210]))
            self.assertEqual(m.zmm[2] & ((1 << 64) - 1), OLD[0])
            self.assertEqual(m.zmm[2] >> 64, (SRC1[1] & 0xFFFFFFFF) * (SRC2[1] & 0xFFFFFFFF))
            m = machine(mod, k={2: 1}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 2, 244, 210]))
            self.assertEqual(m.zmm[2] & ((1 << 64) - 1), (SRC1[0] & 0xFFFFFFFF) * (SRC2[0] & 0xFFFFFFFF))
            self.assertEqual(m.zmm[2] >> 64, OLD[1])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 2, 244, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 130, 244, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 3}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 2, 244, 210]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 3, 0))
if __name__ == "__main__": unittest.main()
