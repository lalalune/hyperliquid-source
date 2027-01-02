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
def pack8(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
def pack16(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
A = [255,255, 255,255, 255,0, 128,128, 0,255, 1,2] + [(i * 37 + 11) & 0xFF for i in range(52)]
A2 = [10,20, 0,0, 200,100, 255,1] + [(i * 53 + 7) & 0xFF for i in range(56)]
B = [127,127, 128,128, 128,127, 127,127, 127,255, 10,20] + [(i * 29 + 3) & 0xFF for i in range(52)]
OLD = [0xA000 + i for i in range(32)]
def s8(v): return v - 256 if v >= 128 else v
def lane_val(a, b, i):
    return max(-32768, min(32767, a[2*i]*s8(b[2*i]) + a[2*i+1]*s8(b[2*i+1]))) & 0xFFFF
def model(a, b, old, mask, z):
    return pack16([lane_val(a, b, i) if mask >> i & 1 else (0 if z else old[i]) for i in range(32)])
ALL = (1 << 32) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,85,67,4,228],20,('x',4),339),([98,226,85,195,4,228],20,('x',4),347),([98,226,125,65,4,192],16,('x',0),257),([98,66,5,199,4,255],31,('x',15),511),([98,66,21,69,4,201],25,('x',9),469),([98,194,117,194,4,214],18,('x',14),282),([98,194,77,70,4,251],23,('x',11),358),([98,98,45,68,4,218],27,('x',2),420),([98,226,101,195,4,207],17,('x',7),315),([98,66,125,65,4,240],30,('x',8),257),([98,194,29,71,4,221],19,('x',13),455),([98,98,93,66,4,229],28,('x',5),322)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmaddubsw", ("x", a), b, 32, cc, 6))
                base = [98,226,85,67,4,228]
                bad = []
                for idx, val in [(1,242),(1,162),(1,225),(1,227),(1,224),(1,230),(1,234),(2,213),(2,81),(2,84),(2,86),(2,87),(3,64),(3,83),(3,75),(3,3),(3,35),(3,99),(4,5),(4,64),(4,0),(5,164),(5,100),(5,36)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 1, 1 << 31]:
                    m = machine(mod, k={3: mask}, zmm={20: pack16(OLD), 21: pack8(A), 4: pack8(B)})
                    m.step(dec(mod, [98,226,85,67,4,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack16(OLD), 21: pack8(A), 4: pack8(B)})
                    m.step(dec(mod, [98,226,85,195,4,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack8(A2), 15: pack8(B)})
                m.step(dec(mod, [98,66,5,199,4,255])); self.assertEqual(m.zmm[31], model(A2, B, [0]*32, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={30: pack16(OLD), 16: pack8(A), 8: pack8(B)})
                m.step(dec(mod, [98,66,125,65,4,240])); self.assertEqual(m.zmm[30], model(A, B, OLD, 0x55555555, 0))
                m = machine(mod, k={5: 0xAAAAAAAA}, zmm={25: pack16(OLD), 29: pack8(A2), 9: pack8(B)})
                m.step(dec(mod, [98,66,21,69,4,201])); self.assertEqual(m.zmm[25], model(A2, B, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack16(OLD), 17: pack8(A), 14: pack8(B)})
                m.step(dec(mod, [98,194,117,194,4,214])); self.assertEqual(m.zmm[18], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={3: ALL}, zmm={21: pack8(A), 4: pack8(B)})
                m.step(dec(mod, [98,226,85,67,4,236])); self.assertEqual(m.zmm[21], model(A, B, [0]*32, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack16(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,226,85,67,4,228]))
            lanes = [(m.zmm[20] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes[:6], [32767, 32768, 65536-32640, 32512, 65536-255, 50])
            m = machine(mod, k={3: 0}, zmm={20: pack16(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,226,85,67,4,228])); self.assertEqual(m.zmm[20], pack16(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack16(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,226,85,195,4,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 31}, zmm={20: pack16(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,226,85,67,4,228]))
            self.assertEqual((m.zmm[20] >> 496) & 0xFFFF, lane_val(A, B, 31))
            self.assertEqual(m.zmm[20] & ((1 << 496) - 1), pack16(OLD) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
