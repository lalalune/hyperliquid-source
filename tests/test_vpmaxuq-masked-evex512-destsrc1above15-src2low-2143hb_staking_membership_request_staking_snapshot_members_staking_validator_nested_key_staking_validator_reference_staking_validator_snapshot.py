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
M64 = (1 << 64) - 1
A = [0, 1, (1 << 63) - 1, 1 << 63, M64, 12345678901234567890, 5, (1 << 64) - 2]
A2 = [9, 0, 1 << 63, (1 << 63) - 1, 7, M64, 6, 3]
B = [1, 0, 1 << 63, (1 << 63) - 1, 0, 12345678901234567889, 5, M64]
OLD = [0xA0A0A0A0A0A0A000 + i for i in range(8)]
def model(a, b, old, mask, z):
    return pack64([max(a[i], b[i]) if mask >> i & 1 else (0 if z else old[i]) for i in range(8)])
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,213,67,63,228],20,('x',4),339),([98,226,213,195,63,228],20,('x',4),347),([98,226,253,65,63,192],16,('x',0),257),([98,66,133,199,63,255],31,('x',15),511),([98,66,149,69,63,201],25,('x',9),469),([98,194,245,194,63,214],18,('x',14),282),([98,194,197,70,63,251],23,('x',11),374),([98,98,157,68,63,218],27,('x',2),452),([98,226,245,67,63,207],17,('x',7),275),([98,66,253,65,63,240],30,('x',8),257),([98,194,229,71,63,221],19,('x',13),311),([98,98,157,66,63,229],28,('x',5),450)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmaxuq", ("x", a), b, 64, cc, 6))
                base = [98,226,213,67,63,228]
                bad = []
                for idx, val in [(1,242),(1,162),(1,224),(1,225),(1,227),(1,234),(2,85),(2,212),(2,214),(2,215),(2,209),(3,64),(3,3),(3,35),(3,99),(3,83),(3,75),(4,62),(4,64),(4,59),(4,60),(4,61),(4,66),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 1, 128, 0x3C, 0xC3, 0x96]:
                    m = machine(mod, k={3: mask}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
                    m.step(dec(mod, [98,226,213,67,63,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
                    m.step(dec(mod, [98,226,213,195,63,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 255}, zmm={31: pack64(A2), 15: pack64(B)})
                m.step(dec(mod, [98,66,133,199,63,255])); self.assertEqual(m.zmm[31], model(A2, B, A2, 255, 1))
                m = machine(mod, k={1: 0x55}, zmm={30: pack64(OLD), 16: pack64(A), 8: pack64(B)})
                m.step(dec(mod, [98,66,253,65,63,240])); self.assertEqual(m.zmm[30], model(A, B, OLD, 0x55, 0))
                m = machine(mod, k={5: 0xAA}, zmm={25: pack64(OLD), 29: pack64(A2), 9: pack64(B)})
                m.step(dec(mod, [98,66,149,69,63,201])); self.assertEqual(m.zmm[25], model(A2, B, OLD, 0xAA, 0))
                m = machine(mod, k={2: 255}, zmm={18: pack64(OLD), 17: pack64(A), 14: pack64(B)})
                m.step(dec(mod, [98,194,245,194,63,214])); self.assertEqual(m.zmm[18], model(A, B, OLD, 255, 1))
                m = machine(mod, k={3: 0xAA}, zmm={20: pack64(A), 4: pack64(B)})
                m.step(dec(mod, [98,226,221,67,63,228])); self.assertEqual(m.zmm[20], model(A, B, A, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: 255}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,226,213,67,63,228])); self.assertEqual(m.zmm[20], pack64([max(A[i], B[i]) for i in range(8)]))
            m = machine(mod, k={3: 0}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,226,213,67,63,228])); self.assertEqual(m.zmm[20], pack64(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,226,213,195,63,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 128}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,226,213,67,63,228]))
            self.assertEqual((m.zmm[20] >> 448) & M64, max(A[7], B[7]))
            self.assertEqual(m.zmm[20] & ((1 << 448) - 1), pack64(OLD) & ((1 << 448) - 1))
            m = machine(mod, k={3: 1}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,226,213,195,63,228]))
            self.assertEqual(m.zmm[20] & M64, max(A[0], B[0])); self.assertEqual(m.zmm[20] >> 64, 0)
            # unsigned, not signed: 2^63 beats 2^63-1, M64 beats 0
            m = machine(mod, k={3: 255}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,226,213,67,63,228]))
            self.assertEqual((m.zmm[20] >> 128) & M64, 1 << 63)
            self.assertEqual((m.zmm[20] >> 256) & M64, M64)
if __name__ == "__main__": unittest.main()
