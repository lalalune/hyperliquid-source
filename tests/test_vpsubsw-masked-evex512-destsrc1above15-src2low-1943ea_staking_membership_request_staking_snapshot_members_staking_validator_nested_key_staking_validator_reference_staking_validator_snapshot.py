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
A = [32767, 32768, 0, 65535, 100, 32767, 32768, 12345, 7976, 8973, 9970, 10967, 11964, 12961, 13958, 14955, 15952, 16949, 17946, 18943, 19940, 20937, 21934, 22931, 23928, 24925, 25922, 26919, 27916, 28913, 29910, 30907]
A2 = [5, 65535, 2, 32767, 1, 0, 4369, 8738, 4911, 5524, 6137, 6750, 7363, 7976, 8589, 9202, 9815, 10428, 11041, 11654, 12267, 12880, 13493, 14106, 14719, 15332, 15945, 16558, 17171, 17784, 18397, 19010]
B = [65535, 1, 1, 65535, 250, 32767, 32768, 53191, 3123, 3512, 3901, 4290, 4679, 5068, 5457, 5846, 6235, 6624, 7013, 7402, 7791, 8180, 8569, 8958, 9347, 9736, 10125, 10514, 10903, 11292, 11681, 12070]
OLD = [0xA000 + 37 * i for i in range(32)]
def sat(a, b):
    sa = a - 65536 if a >= 32768 else a
    sb = b - 65536 if b >= 32768 else b
    return max(-32768, min(32767, sa - sb)) & 0xFFFF
def model(a, b, old, mask, z):
    return pack16([sat(a[i], b[i]) if mask >> i & 1 else (0 if z else old[i]) for i in range(32)])
ALL = (1 << 32) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,85,67,233,228],20,('x',4),339),([98,225,85,195,233,228],20,('x',4),347),([98,225,125,65,233,192],16,('x',0),257),([98,65,5,199,233,255],31,('x',15),511),([98,65,21,69,233,201],25,('x',9),469),([98,193,117,194,233,214],18,('x',14),282),([98,193,77,70,233,251],23,('x',11),358),([98,97,29,68,233,218],27,('x',2),452),([98,225,101,195,233,207],17,('x',7),315),([98,65,125,65,233,240],30,('x',8),257),([98,193,93,71,233,221],19,('x',13),327),([98,97,45,66,233,229],28,('x',5),418)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsubsw", ("x", a), b, 32, cc, 6))
                base = [98,225,85,67,233,228]
                bad = []
                for idx, val in [(1,241),(1,161),(1,224),(1,226),(1,227),(1,233),(2,213),(2,81),(2,84),(2,86),(2,87),(3,64),(3,3),(3,35),(3,99),(3,83),(3,75),(4,232),(4,234),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, (1 << 31) | 1, 0xFFFF, 0xFFFF0000, 0x0F0F0F0F, 0xF0F0F0F0]:
                    m = machine(mod, k={3: mask}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
                    m.step(dec(mod, [98,225,85,67,233,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
                    m.step(dec(mod, [98,225,85,195,233,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack16(A2), 15: pack16(B)})
                m.step(dec(mod, [98,65,5,199,233,255])); self.assertEqual(m.zmm[31], model(A2, B, A2, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={30: pack16(OLD), 16: pack16(A), 8: pack16(B)})
                m.step(dec(mod, [98,65,125,65,233,240])); self.assertEqual(m.zmm[30], model(A, B, OLD, 0x55555555, 0))
                m = machine(mod, k={5: 0xAAAAAAAA}, zmm={25: pack16(OLD), 29: pack16(A2), 9: pack16(B)})
                m.step(dec(mod, [98,65,21,69,233,201])); self.assertEqual(m.zmm[25], model(A2, B, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack16(OLD), 17: pack16(A), 14: pack16(B)})
                m.step(dec(mod, [98,193,117,194,233,214])); self.assertEqual(m.zmm[18], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={3: ALL}, zmm={21: pack16(OLD), 4: pack16(B)})
                m.step(dec(mod, [98,225,85,67,233,236])); self.assertEqual(m.zmm[21], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,225,85,67,233,228]))
            lanes = [(m.zmm[20] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [32767, 32768, 65535, 0, 65386, 0, 0, 24690, 4853, 5461, 6069, 6677, 7285, 7893, 8501, 9109, 9717, 10325, 10933, 11541, 12149, 12757, 13365, 13973, 14581, 15189, 15797, 16405, 17013, 17621, 18229, 18837])
            self.assertEqual(lanes[0], 32767)
            self.assertEqual(lanes[1], 0x8000)
            self.assertEqual(lanes[2], 0xFFFF)
            m = machine(mod, k={3: 0}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,225,85,67,233,228])); self.assertEqual(m.zmm[20], pack16(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,225,85,195,233,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 31}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,225,85,67,233,228]))
            self.assertEqual((m.zmm[20] >> 496) & 0xFFFF, 18837)
            self.assertEqual(m.zmm[20] & ((1 << 496) - 1), pack16(OLD) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
