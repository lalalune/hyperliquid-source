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
def pack_q(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC1 = [0x0123456789ABCDEF, 1, 0x8000000000000001, 0xFFFFFFFFFFFFFFFF, 3, 0xDEADBEEFCAFEBABE, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555]
COUNTS = [0, 1, 63, 64, 65, 255, (1 << 64) - 1, 32]
OLD = [0xA000000000000000 + i for i in range(8)]
def model(src1, counts, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            c = counts[lane]
            out.append(0 if c > 63 else (src1[lane] << c) & ((1 << 64) - 1))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_q(out)
class MaskedReg512DestCountAbove15DataLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,162,213,74,71,204], 17, ('x', 20), 82), ([98,162,213,202,71,204], 17, ('x', 20), 90), ([98,162,253,73,71,192], 16, ('x', 16), 1), ([98,2,133,207,71,255], 31, ('x', 31), 255), ([98,2,181,77,71,193], 24, ('x', 25), 149), ([98,162,237,75,71,225], 20, ('x', 17), 35), ([98,130,165,204,71,211], 18, ('x', 27), 188), ([98,162,197,78,71,250], 23, ('x', 18), 118), ([98,2,141,201,71,230], 28, ('x', 30), 233), ([98,130,189,79,71,216], 19, ('x', 24), 135), ([98,34,229,202,71,211], 26, ('x', 19), 58), ([98,2,157,77,71,244], 30, ('x', 28), 197)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsllvq", ("x", a), b, 8, cc, 6))
                base = [98,162,213,74,71,204]
                bad = []
                for idx, val in [(1,178),(1,226),(1,163),(1,160),(1,166),(2,85),(2,209),(2,212),(2,214),(2,215),(3,66),(3,72),(3,90),(3,10),(3,42),(3,106),(4,70),(4,69),(4,0),(5,76),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={17: pack_q(OLD), 5: pack_q(SRC1), 20: pack_q(COUNTS)})
                    m.step(dec(mod, [98,162,213,74,71,204]))
                    self.assertEqual(m.zmm[17], model(SRC1, COUNTS, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC1, COUNTS, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack_q(OLD), 5: pack_q(SRC1), 20: pack_q(COUNTS)})
                    m.step(dec(mod, [98,162,213,202,71,204]))
                    self.assertEqual(m.zmm[17], model(SRC1, COUNTS, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={31: pack_q(OLD), 15: pack_q(SRC1)})
                m.step(dec(mod, [98,2,133,207,71,255])); self.assertEqual(m.zmm[31], model(SRC1, OLD, OLD, 0xFF, 1))
                # dest aliases count source (zmm17): read before write
                m = machine(mod, k={2: 0xAA}, zmm={17: pack_q(COUNTS), 5: pack_q(SRC1)})
                m.step(dec(mod, [98,162,213,74,71,201])); self.assertEqual(m.zmm[17], model(SRC1, COUNTS, COUNTS, 0xAA, 0))
                m = machine(mod, k={5: 0x55}, zmm={24: pack_q(OLD), 9: pack_q(SRC1), 25: pack_q(COUNTS)})
                m.step(dec(mod, [98,2,181,77,71,193])); self.assertEqual(m.zmm[24], model(SRC1, COUNTS, OLD, 0x55, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={17: pack_q(OLD), 5: pack_q(SRC1), 20: pack_q(COUNTS)})
            m.step(dec(mod, [98,162,213,74,71,204]))
            lanes = [(m.zmm[17] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            # count0 identity, count1 double, count63 keeps low bit at top,
            # count64/65/255/all-ones give zero (count not masked to 6 bits)
            self.assertEqual(lanes[0], SRC1[0])
            self.assertEqual(lanes[1], 2)
            self.assertEqual(lanes[2], 1 << 63)
            self.assertEqual(lanes[3:7], [0, 0, 0, 0])
            self.assertEqual(lanes[7], (SRC1[7] << 32) & ((1 << 64) - 1))
            m = machine(mod, k={2: 0}, zmm={17: pack_q(OLD), 5: pack_q(SRC1), 20: pack_q(COUNTS)})
            m.step(dec(mod, [98,162,213,74,71,204])); self.assertEqual(m.zmm[17], pack_q(OLD))
            m = machine(mod, k={2: 0}, zmm={17: pack_q(OLD), 5: pack_q(SRC1), 20: pack_q(COUNTS)})
            m.step(dec(mod, [98,162,213,202,71,204])); self.assertEqual(m.zmm[17], 0)
if __name__ == "__main__": unittest.main()
