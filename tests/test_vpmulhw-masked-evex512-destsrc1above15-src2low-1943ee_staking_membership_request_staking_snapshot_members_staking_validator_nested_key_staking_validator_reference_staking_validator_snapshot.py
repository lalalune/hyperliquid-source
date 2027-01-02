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
def s16(v):
    return v - 0x10000 if v & 0x8000 else v
A = [0, 1, 32767, 32768, 65535, 16384, 49152, 12345, 65534, 30000, 32769, 256, 32512, 999, 43690, 21845, 2, 32768, 32767, 4660, 60876, 1000, 64536, 32767, 40000, 16385, 49151, 17, 65280, 255, 24576, 40960]
A2 = [5, 65535, 2, 32767, 32768, 0, 4369, 8738, 333, 444, 555, 666, 777, 888, 999, 0, 16384, 16384, 32768, 4096, 61440, 2000, 32768, 32767, 4660, 60876, 257, 65279, 32639, 32896, 13107, 52428]
B = [1, 2, 32767, 32768, 65535, 16384, 16384, 65534, 30000, 65534, 32767, 256, 255, 65535, 43690, 21845, 32768, 2, 65535, 4096, 4096, 64536, 1000, 2, 40000, 49151, 16385, 65280, 255, 32512, 40960, 24576]
OLD = [0xA000 + 37 * i for i in range(32)]
def model(a, b, old, mask, z):
    return pack16([(((s16(a[i]) * s16(b[i])) >> 16) & 0xFFFF) if mask >> i & 1 else (0 if z else old[i]) for i in range(32)])
ALL = (1 << 32) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,85,67,229,228],20,('x',4),339),([98,225,85,195,229,228],20,('x',4),347),([98,225,125,65,229,192],16,('x',0),257),([98,65,5,199,229,255],31,('x',15),511),([98,65,21,69,229,201],25,('x',9),469),([98,193,117,194,229,214],18,('x',14),282),([98,193,77,70,229,251],23,('x',11),358),([98,97,29,68,229,218],27,('x',2),452),([98,225,101,195,229,207],17,('x',7),315),([98,65,125,65,229,240],30,('x',8),257),([98,193,93,71,229,221],19,('x',13),327),([98,97,45,66,229,229],28,('x',5),418)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmulhw", ("x", a), b, 32, cc, 6))
                base = [98,225,85,67,229,228]
                bad = []
                for idx, val in [(1,241),(1,161),(1,224),(1,226),(1,227),(1,233),(2,213),(2,81),(2,84),(2,86),(2,87),(3,64),(3,3),(3,35),(3,99),(3,83),(3,75),(4,228),(4,230),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, (1 << 31) | 1, 0xFFFF, 0xFFFF0000, 0x0F0F0F0F, 0xF0F0F0F0]:
                    m = machine(mod, k={3: mask}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
                    m.step(dec(mod, [98,225,85,67,229,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
                    m.step(dec(mod, [98,225,85,195,229,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack16(A2), 15: pack16(B)})
                m.step(dec(mod, [98,65,5,199,229,255])); self.assertEqual(m.zmm[31], model(A2, B, A2, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={30: pack16(OLD), 16: pack16(A), 8: pack16(B)})
                m.step(dec(mod, [98,65,125,65,229,240])); self.assertEqual(m.zmm[30], model(A, B, OLD, 0x55555555, 0))
                m = machine(mod, k={5: 0xAAAAAAAA}, zmm={25: pack16(OLD), 29: pack16(A2), 9: pack16(B)})
                m.step(dec(mod, [98,65,21,69,229,201])); self.assertEqual(m.zmm[25], model(A2, B, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack16(OLD), 17: pack16(A), 14: pack16(B)})
                m.step(dec(mod, [98,193,117,194,229,214])); self.assertEqual(m.zmm[18], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={3: ALL}, zmm={21: pack16(OLD), 4: pack16(B)})
                m.step(dec(mod, [98,225,85,67,229,236])); self.assertEqual(m.zmm[21], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,225,85,67,229,228]))
            lanes = [(m.zmm[20] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [0, 0, 16383, 16384, 0, 4096, 61440, 65535, 65535, 65535, 49152, 1, 126, 65535, 7282, 7281, 65535, 65535, 65535, 291, 65244, 65520, 65520, 0, 9950, 61439, 61439, 65535, 65535, 126, 56320, 56320])
            self.assertEqual(lanes[2], 0x3FFF)
            self.assertEqual(lanes[3], 0x4000)
            self.assertEqual(lanes[4], 0x0000)
            m = machine(mod, k={3: 0}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,225,85,67,229,228])); self.assertEqual(m.zmm[20], pack16(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,225,85,195,229,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 31}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,225,85,67,229,228]))
            self.assertEqual((m.zmm[20] >> 496) & 0xFFFF, 56320)
            self.assertEqual(m.zmm[20] & ((1 << 496) - 1), pack16(OLD) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
