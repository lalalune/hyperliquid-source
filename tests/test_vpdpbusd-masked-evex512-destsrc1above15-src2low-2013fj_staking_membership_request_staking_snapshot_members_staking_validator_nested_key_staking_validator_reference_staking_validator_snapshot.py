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
def dwords_of_bytes(vals):
    return [sum(vals[4 * i + j] << (8 * j) for j in range(4)) for i in range(16)]
def bytes_of_dwords(vals):
    return [(vals[i] >> (8 * j)) & 0xFF for i in range(16) for j in range(4)]
A = [255, 0, 0, 0, 255, 255, 255, 255, 1, 0, 0, 0, 255, 128, 64, 32, 11, 48, 85, 122, 159, 196, 233, 14, 51, 88, 125, 162, 199, 236, 17, 54, 91, 128, 165, 202, 239, 20, 57, 94, 131, 168, 205, 242, 23, 60, 97, 134, 171, 208, 245, 26, 63, 100, 137, 174, 211, 248, 29, 66, 103, 140, 177, 214]
A2 = [200, 229, 2, 31, 60, 89, 118, 147, 176, 205, 234, 7, 36, 65, 94, 123, 152, 181, 210, 239, 12, 41, 70, 99, 128, 157, 186, 215, 244, 17, 46, 75, 104, 133, 162, 191, 220, 249, 22, 51, 80, 109, 138, 167, 196, 225, 254, 27, 56, 85, 114, 143, 172, 201, 230, 3, 32, 61, 90, 119, 148, 177, 206, 235]
B = [128, 0, 0, 0, 127, 127, 127, 127, 1, 0, 0, 0, 128, 255, 2, 254, 7, 60, 113, 166, 219, 16, 69, 122, 175, 228, 25, 78, 131, 184, 237, 34, 87, 140, 193, 246, 43, 96, 149, 202, 255, 52, 105, 158, 211, 8, 61, 114, 167, 220, 17, 70, 123, 176, 229, 26, 79, 132, 185, 238, 35, 88, 141, 194]
OLD = [0, 2147483647, 4294967295, 2147483648, 305419896, 322262905, 339105914, 355948923, 372791932, 389634941, 406477950, 423320959, 440163968, 457006977, 473849986, 490692995]
def s8(v):
    return v - 256 if v >= 128 else v
def model(a, b, old, mask, z):
    lanes = []
    for i in range(16):
        if mask >> i & 1:
            dot = sum(a[4 * i + j] * s8(b[4 * i + j]) for j in range(4))
            lanes.append((old[i] + dot) & 0xFFFFFFFF)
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
                for raw, a, b, cc in [([98,226,85,67,80,228],20,("x",4),339),([98,226,85,195,80,228],20,("x",4),347),([98,226,125,65,80,192],16,("x",0),257),([98,66,5,199,80,255],31,("x",15),511),([98,66,21,69,80,201],25,("x",9),469),([98,194,117,194,80,214],18,("x",14),282),([98,194,93,70,80,251],23,("x",11),326),([98,98,29,68,80,218],27,("x",2),452),([98,226,93,195,80,207],17,("x",7),331),([98,66,125,65,80,240],30,("x",8),257),([98,194,45,71,80,221],19,("x",13),423),([98,98,77,66,80,229],28,("x",5),354)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpdpbusd", ("x", a), b, 16, cc, 6))
                base = [98,226,85,67,80,228]
                bad = []
                for idx, val in [(1,242),(1,162),(1,224),(1,225),(1,227),(1,230),(2,213),(2,81),(2,84),(2,86),(2,87),(3,64),(3,3),(3,35),(3,99),(3,83),(3,75),(4,79),(4,81),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0x0F0F, 0xF0F0]:
                    m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 21: pack8(A), 4: pack8(B)})
                    m.step(dec(mod, [98,226,85,67,80,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 21: pack8(A), 4: pack8(B)})
                    m.step(dec(mod, [98,226,85,195,80,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack8(A2), 15: pack8(B)})
                m.step(dec(mod, [98,66,5,199,80,255])); self.assertEqual(m.zmm[31], model(A2, B, dwords_of_bytes(A2), ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={30: pack32(OLD), 16: pack8(A), 8: pack8(B)})
                m.step(dec(mod, [98,66,125,65,80,240])); self.assertEqual(m.zmm[30], model(A, B, OLD, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={25: pack32(OLD), 29: pack8(A2), 9: pack8(B)})
                m.step(dec(mod, [98,66,21,69,80,201])); self.assertEqual(m.zmm[25], model(A2, B, OLD, 0xAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack32(OLD), 17: pack8(A), 14: pack8(B)})
                m.step(dec(mod, [98,194,117,194,80,214])); self.assertEqual(m.zmm[18], model(A, B, OLD, ALL, 1))
                # dest aliases src1: old dest is both accumulator and unsigned bytes, read before write
                m = machine(mod, k={3: ALL}, zmm={21: pack32(OLD), 4: pack8(B)})
                m.step(dec(mod, [98,226,85,67,80,236])); self.assertEqual(m.zmm[21], model(bytes_of_dwords(OLD), B, OLD, ALL, 0))
                m = machine(mod, k={3: 0x5555}, zmm={21: pack32(OLD), 4: pack8(B)})
                m.step(dec(mod, [98,226,85,67,80,236])); self.assertEqual(m.zmm[21], model(bytes_of_dwords(OLD), B, OLD, 0x5555, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack32(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,226,85,67,80,228]))
            lanes = [(m.zmm[20] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes, [4294934656, 2147613187, 0, 2147450944, 305421478, 322277943, 339115080, 355908569, 372772586, 389635963, 406484364, 423341597, 440147246, 457007551, 473832656, 490675297])
            self.assertEqual(lanes[0], 0xFFFF8080)
            self.assertEqual(lanes[2], 0)
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,226,85,67,80,228])); self.assertEqual(m.zmm[20], pack32(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,226,85,195,80,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 15}, zmm={20: pack32(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,226,85,67,80,228]))
            self.assertEqual((m.zmm[20] >> 480) & 0xFFFFFFFF, 490675297)
            self.assertEqual(m.zmm[20] & ((1 << 480) - 1), pack32(OLD) & ((1 << 480) - 1))
            m = machine(mod, k={3: 1 << 15}, zmm={20: pack32(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,226,85,195,80,228]))
            self.assertEqual((m.zmm[20] >> 480) & 0xFFFFFFFF, 490675297)
            self.assertEqual(m.zmm[20] & ((1 << 480) - 1), 0)
if __name__ == "__main__": unittest.main()
