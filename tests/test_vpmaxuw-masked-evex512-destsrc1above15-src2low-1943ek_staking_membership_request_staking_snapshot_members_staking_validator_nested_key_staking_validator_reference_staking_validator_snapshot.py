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
def pack16(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
A = [0, 1, 65535, 32767, 32768, 12345, 65534, 42, 1000, 4660, 48879, 7, 32769, 999, 65280, 3, 43690, 21845, 255, 65281, 31337, 32766, 2, 65535, 257, 32896, 65534, 17, 49152, 16383, 36864, 1]
A2 = [5, 65535, 2, 32767, 1, 0, 4369, 8738, 333, 444, 555, 666, 777, 888, 999, 0, 4660, 17185, 65535, 1, 32768, 32767, 65534, 3, 43690, 21845, 2, 4096, 8192, 12288, 16384, 65535]
B = [1, 2, 1, 1, 65535, 54321, 3, 65494, 2000, 34661, 4369, 65535, 32767, 1, 255, 65533, 21845, 43690, 1, 255, 1234, 2, 65534, 1, 65278, 32896, 2, 65520, 16384, 49153, 28672, 65535]
OLD = [40960, 40997, 41034, 41071, 41108, 41145, 41182, 41219, 41256, 41293, 41330, 41367, 41404, 41441, 41478, 41515, 41552, 41589, 41626, 41663, 41700, 41737, 41774, 41811, 41848, 41885, 41922, 41959, 41996, 42033, 42070, 42107]
def model(a, b, old, mask, z):
    return pack16([max(a[i], b[i]) if mask >> i & 1 else (0 if z else old[i]) for i in range(32)])
ALL = (1 << 32) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,85,67,62,228],20,('x',4),339),([98,226,85,195,62,228],20,('x',4),347),([98,226,125,65,62,192],16,('x',0),257),([98,66,5,199,62,255],31,('x',15),511),([98,66,21,69,62,201],25,('x',9),469),([98,194,117,194,62,214],18,('x',14),282),([98,194,77,70,62,251],23,('x',11),358),([98,98,29,68,62,218],27,('x',2),452),([98,226,101,195,62,207],17,('x',7),315),([98,66,125,65,62,240],30,('x',8),257),([98,194,93,71,62,221],19,('x',13),327),([98,98,45,66,62,229],28,('x',5),418)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmaxuw", ("x", a), b, 32, cc, 6))
                base = [98,226,85,67,62,228]
                bad = []
                for idx, val in [(1,242),(1,162),(1,225),(1,227),(1,228),(1,234),(2,213),(2,81),(2,84),(2,86),(2,87),(3,64),(3,3),(3,35),(3,99),(3,83),(3,75),(4,61),(4,63),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, (1 << 31) | 1, 0xFFFF, 0xFFFF0000, 0x0F0F0F0F, 0xF0F0F0F0]:
                    m = machine(mod, k={3: mask}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
                    m.step(dec(mod, [98,226,85,67,62,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
                    m.step(dec(mod, [98,226,85,195,62,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack16(A2), 15: pack16(B)})
                m.step(dec(mod, [98,66,5,199,62,255])); self.assertEqual(m.zmm[31], model(A2, B, A2, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={30: pack16(OLD), 16: pack16(A), 8: pack16(B)})
                m.step(dec(mod, [98,66,125,65,62,240])); self.assertEqual(m.zmm[30], model(A, B, OLD, 0x55555555, 0))
                m = machine(mod, k={5: 0xAAAAAAAA}, zmm={25: pack16(OLD), 29: pack16(A2), 9: pack16(B)})
                m.step(dec(mod, [98,66,21,69,62,201])); self.assertEqual(m.zmm[25], model(A2, B, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack16(OLD), 17: pack16(A), 14: pack16(B)})
                m.step(dec(mod, [98,194,117,194,62,214])); self.assertEqual(m.zmm[18], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={3: ALL}, zmm={21: pack16(OLD), 4: pack16(B)})
                m.step(dec(mod, [98,226,85,67,62,236])); self.assertEqual(m.zmm[21], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,226,85,67,62,228]))
            lanes = [(m.zmm[20] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [1, 2, 65535, 32767, 65535, 54321, 65534, 65494, 2000, 34661, 48879, 65535, 32769, 999, 65280, 65533, 43690, 43690, 255, 65281, 31337, 32766, 65534, 65535, 65278, 32896, 65534, 65520, 49152, 49153, 36864, 65535])
            self.assertEqual(lanes[2], 0xFFFF)
            self.assertEqual(lanes[3], 0x7FFF)
            self.assertEqual(lanes[12], 0x8001)
            m = machine(mod, k={3: 0}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,226,85,67,62,228])); self.assertEqual(m.zmm[20], pack16(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,226,85,195,62,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 31}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,226,85,67,62,228]))
            self.assertEqual((m.zmm[20] >> 496) & 0xFFFF, 0xFFFF)
            self.assertEqual(m.zmm[20] & ((1 << 496) - 1), pack16(OLD) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
