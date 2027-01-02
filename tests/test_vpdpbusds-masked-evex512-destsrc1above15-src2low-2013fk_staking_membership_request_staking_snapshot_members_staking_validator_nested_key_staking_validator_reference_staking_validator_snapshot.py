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
def pack32(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
A = [255, 255, 255, 255, 255, 255, 255, 255, 1, 2, 3, 4, 255, 0, 128, 1, 0, 0, 0, 0, 10, 20, 30, 40, 235, 40, 101, 162, 16, 77, 138, 199, 53, 114, 175, 236, 90, 151, 212, 17, 127, 188, 249, 54, 164, 225, 30, 91, 201, 6, 67, 128, 238, 43, 104, 165, 19, 80, 141, 202, 56, 117, 178, 239]
A2 = [255, 255, 255, 255, 255, 255, 255, 255, 239, 12, 41, 70, 99, 128, 157, 186, 215, 244, 17, 46, 75, 104, 133, 162, 191, 220, 249, 22, 51, 80, 109, 138, 167, 196, 225, 254, 27, 56, 85, 114, 143, 172, 201, 230, 3, 32, 61, 90, 119, 148, 177, 206, 235, 8, 37, 66, 95, 124, 153, 182, 211, 240, 13, 42]
B = [127, 127, 127, 127, 128, 128, 128, 128, 10, 236, 30, 216, 255, 127, 128, 127, 127, 128, 255, 1, 1, 2, 3, 4, 6, 103, 200, 41, 59, 156, 253, 94, 112, 209, 50, 147, 165, 6, 103, 200, 218, 59, 156, 253, 15, 112, 209, 50, 68, 165, 6, 103, 121, 218, 59, 156, 174, 15, 112, 209, 227, 68, 165, 6]
OLD = [2147483647, -2147483648, 2147483600, -2147483600, 0, 100, -100, 2147483647, -2147483648, 1000000, -1000000, 123456789, -123456789, 2147483640, -2147483640, 42]
def model(a, b, old, mask, z):
    lanes = []
    for i in range(16):
        if mask >> i & 1:
            dot = sum(a[4 * i + j] * (b[4 * i + j] - 256 if b[4 * i + j] >= 128 else b[4 * i + j]) for j in range(4))
            lanes.append(max(-2147483648, min(2147483647, old[i] + dot)))
        elif z:
            lanes.append(0)
        else:
            lanes.append(old[i])
    return pack32(lanes)
ALL = (1 << 16) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,85,67,81,228],20,('x',4),339),([98,226,85,195,81,228],20,('x',4),347),([98,226,125,65,81,192],16,('x',0),257),([98,66,5,199,81,255],31,('x',15),511),([98,66,21,69,81,201],25,('x',9),469),([98,194,117,194,81,214],18,('x',14),282),([98,194,77,70,81,251],23,('x',11),358),([98,98,29,68,81,218],27,('x',2),452),([98,226,93,195,81,207],17,('x',7),331),([98,66,125,65,81,240],30,('x',8),257),([98,194,109,71,81,221],19,('x',13),295),([98,98,61,66,81,229],28,('x',5),386)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpdpbusds", ("x", a), b, 16, cc, 6))
                base = [98,226,85,67,81,228]
                bad = []
                for idx, val in [(1,225),(1,227),(1,224),(1,162),(1,242),(1,238),(2,213),(2,84),(2,86),(2,87),(2,81),(3,64),(3,3),(3,35),(3,99),(3,83),(3,75),(4,80),(4,82),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0x0F0F, 0xF0F0]:
                    m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 21: pack8(A), 4: pack8(B)})
                    m.step(dec(mod, [98,226,85,67,81,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 21: pack8(A), 4: pack8(B)})
                    m.step(dec(mod, [98,226,85,195,81,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack8(A2), 15: pack8(B)})
                m.step(dec(mod, [98,66,5,199,81,255])); self.assertEqual(m.zmm[31], model(A2, B, [(v if v < 2147483648 else v - 4294967296) for v in [(pack8(A2) >> (32 * i)) & 0xFFFFFFFF for i in range(16)]], ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={30: pack32(OLD), 16: pack8(A), 8: pack8(B)})
                m.step(dec(mod, [98,66,125,65,81,240])); self.assertEqual(m.zmm[30], model(A, B, OLD, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={25: pack32(OLD), 29: pack8(A2), 9: pack8(B)})
                m.step(dec(mod, [98,66,21,69,81,201])); self.assertEqual(m.zmm[25], model(A2, B, OLD, 0xAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack32(OLD), 17: pack8(A), 14: pack8(B)})
                m.step(dec(mod, [98,194,117,194,81,214])); self.assertEqual(m.zmm[18], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={3: ALL}, zmm={21: pack32(OLD), 4: pack8(B)})
                m.step(dec(mod, [98,226,85,67,81,236])); self.assertEqual(m.zmm[21], model([v & 0xFF for v in pack32(OLD).to_bytes(64, "little")], B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack32(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,226,85,67,81,228]))
            lanes = [(m.zmm[20] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes, [2147483647, 2147483648, 2147483500, 2147483648, 0, 400, 6416, 2147483647, 2147483648, 1013600, 4293948500, 123487589, 4171537215, 2147483647, 2147489596, 4294958906])
            self.assertEqual(lanes[0], 0x7FFFFFFF)
            self.assertEqual(lanes[1], 0x80000000)
            self.assertEqual(lanes[5], 400)
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,226,85,67,81,228])); self.assertEqual(m.zmm[20], pack32(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,226,85,195,81,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 15}, zmm={20: pack32(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,226,85,67,81,228]))
            self.assertEqual((m.zmm[20] >> 480) & 0xFFFFFFFF, 4294958906)
            self.assertEqual(m.zmm[20] & ((1 << 480) - 1), pack32(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
