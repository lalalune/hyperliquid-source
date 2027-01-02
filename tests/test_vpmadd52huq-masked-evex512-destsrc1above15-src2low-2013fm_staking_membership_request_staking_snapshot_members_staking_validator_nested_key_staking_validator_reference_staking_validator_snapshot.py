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
def pack64(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
M52 = (1 << 52) - 1
M64 = (1 << 64) - 1
A = [4503599627370495, 2251799813685248, 4503599627370496, 18446744073709551615, 0, 4503599627370501, 123456789012345, 12375893027014019499]
A2 = [5, 4503599627370495, 4503599627370496, 7, 18446744073709551615, 2251799813685248, 999999999999, 1152921504606859321]
B = [4503599627370495, 2, 18446744073709551615, 3, 18446744073709551615, 1125899906842624, 98765432109876, 18442257988080732005]
OLD = [1152921504606846976, 18446744073709551615, 81985529216486895, 18364758544493064720, 6148914691236517205, 12297829382473034410, 4294967295, 16045690984503098046]
def model(a, b, old, mask, z):
    return pack64([((old[i] + (((a[i] & M52) * (b[i] & M52)) >> 52)) & M64) if mask >> i & 1 else (0 if z else old[i]) for i in range(8)])
ALL = (1 << 8) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,213,67,181,228],20,('x',4),339),([98,226,213,195,181,228],20,('x',4),347),([98,226,253,65,181,192],16,('x',0),257),([98,66,133,199,181,255],31,('x',15),511),([98,66,149,69,181,201],25,('x',9),469),([98,194,245,194,181,214],18,('x',14),282),([98,194,173,70,181,251],23,('x',11),422),([98,98,157,68,181,218],27,('x',2),452),([98,226,221,195,181,207],17,('x',7),331),([98,66,253,65,181,240],30,('x',8),257),([98,194,205,71,181,221],19,('x',13),359),([98,98,189,66,181,229],28,('x',5),386)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmadd52huq", ("x", a), b, 8, cc, 6))
                base = [98,226,213,67,181,228]
                bad = []
                for idx, val in [(1,162),(1,242),(1,225),(1,227),(1,224),(1,234),(1,230),(2,85),(2,209),(2,212),(2,214),(2,215),(3,3),(3,35),(3,99),(3,83),(3,75),(3,64),(4,180),(4,182),(4,183),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, (1 << 7) | 1, 0x0F, 0xF0, 0x3C, 0xC3]:
                    m = machine(mod, k={3: mask}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
                    m.step(dec(mod, [98,226,213,67,181,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
                    m.step(dec(mod, [98,226,213,195,181,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack64(A2), 15: pack64(B)})
                m.step(dec(mod, [98,66,133,199,181,255])); self.assertEqual(m.zmm[31], model(A2, B, A2, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={30: pack64(OLD), 16: pack64(A), 8: pack64(B)})
                m.step(dec(mod, [98,66,253,65,181,240])); self.assertEqual(m.zmm[30], model(A, B, OLD, 0x55, 0))
                m = machine(mod, k={5: 0xAA}, zmm={25: pack64(OLD), 29: pack64(A2), 9: pack64(B)})
                m.step(dec(mod, [98,66,149,69,181,201])); self.assertEqual(m.zmm[25], model(A2, B, OLD, 0xAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack64(OLD), 17: pack64(A), 14: pack64(B)})
                m.step(dec(mod, [98,194,245,194,181,214])); self.assertEqual(m.zmm[18], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={3: ALL}, zmm={21: pack64(OLD), 4: pack64(B)})
                m.step(dec(mod, [98,226,213,67,181,236])); self.assertEqual(m.zmm[21], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,226,213,67,181,228]))
            lanes = [(m.zmm[20] >> (64 * i)) & M64 for i in range(8)]
            self.assertEqual(lanes, [1157425104234217470, 0, 81985529216486895, 18364758544493064722, 6148914691236517205, 12297829382473034411, 2711743258123, 16045690989368097643])
            self.assertEqual(lanes[1], 0)
            self.assertEqual(lanes[2], OLD[2])
            m = machine(mod, k={3: 0}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,226,213,67,181,228])); self.assertEqual(m.zmm[20], pack64(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,226,213,195,181,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 7}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,226,213,67,181,228]))
            self.assertEqual((m.zmm[20] >> 448) & M64, 16045690989368097643)
            self.assertEqual(m.zmm[20] & ((1 << 448) - 1), pack64(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
