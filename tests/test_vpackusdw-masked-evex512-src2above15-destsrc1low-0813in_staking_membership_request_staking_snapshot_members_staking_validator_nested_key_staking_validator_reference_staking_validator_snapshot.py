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
def pack32(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
def pack16(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
A = [2147483647, -1, 65535, 65536, 0, 1, -2147483648, 70000, 12345, -5, 65534, 100000, 42, -100, 65535, 2]
A2 = [65536, 65535, -1, 2147483647, 70000, -2147483648, 1, 0, 100000, 65534, -5, 12345, -100, 42, 2, 65535]
B = [0, 65535, 65536, -1, 2147483647, 123, 456, -999, 65535, 0, -1, 65536, 99999, 17, -17, 30000]
OLD = [1000, 1037, 1074, 1111, 1148, 1185, 1222, 1259, 1296, 1333, 1370, 1407, 1444, 1481, 1518, 1555, 1592, 1629, 1666, 1703, 1740, 1777, 1814, 1851, 1888, 1925, 1962, 1999, 2036, 2073, 2110, 2147]
def sat(v):
    return 0 if v < 0 else 65535 if v > 65535 else v
def model(a, b, old, mask, z):
    packed = [0] * 32
    for chunk in range(4):
        for i in range(4):
            packed[chunk * 8 + i] = sat(a[chunk * 4 + i])
            packed[chunk * 8 + 4 + i] = sat(b[chunk * 4 + i])
    return pack16([packed[i] if mask >> i & 1 else (0 if z else old[i]) for i in range(32)])
ALL = (1 << 32) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 101, 74, 43, 209], 2, ('x', 17), 50), ([98, 178, 101, 202, 43, 209], 2, ('x', 17), 58), ([98, 18, 125, 207, 43, 255], 15, ('x', 31), 15), ([98, 178, 5, 73, 43, 192], 0, ('x', 16), 241), ([98, 50, 85, 75, 43, 204], 9, ('x', 20), 83), ([98, 18, 13, 205, 43, 197], 8, ('x', 29), 237), ([98, 178, 117, 78, 43, 251], 7, ('x', 19), 22), ([98, 178, 45, 76, 43, 221], 3, ('x', 21), 164), ([98, 50, 77, 74, 43, 230], 12, ('x', 22), 98), ([98, 178, 109, 73, 43, 201], 1, ('x', 17), 33), ([98, 146, 61, 73, 43, 232], 5, ('x', 24), 129), ([98, 50, 69, 79, 43, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpackusdw", ("x", a), b, 32, cc, 6))
                base = [98,178,101,74,43,209]
                bad = []
                for idx, val in [(1,177),(1,179),(1,176),(1,162),(1,210),(2,229),(2,97),(2,100),(2,102),(2,103),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,0),(4,255),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, (1 << 31) | 1, 0xFF, 0xFF << 24, 0xFF00FF00, 0x0F0F0F0F]:
                    m = machine(mod, k={2: mask}, zmm={2: pack16(OLD), 3: pack32(A), 17: pack32(B)})
                    m.step(dec(mod, [98,178,101,74,43,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack16(OLD), 3: pack32(A), 17: pack32(B)})
                    m.step(dec(mod, [98,178,101,202,43,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack16(OLD), 0: pack32(A2), 31: pack32(B)})
                m.step(dec(mod, [98, 18, 125, 207, 43, 255])); self.assertEqual(m.zmm[15], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack16(OLD), 15: pack32(A), 16: pack32(B)})
                m.step(dec(mod, [98, 178, 5, 73, 43, 192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack16(OLD), 5: pack32(A2), 20: pack32(B)})
                m.step(dec(mod, [98, 50, 85, 75, 43, 204])); self.assertEqual(m.zmm[9], model(A2, B, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack16(OLD), 14: pack32(A), 29: pack32(B)})
                m.step(dec(mod, [98, 18, 13, 205, 43, 197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                alias_a = []
                for i in range(16):
                    v = OLD[2 * i] | (OLD[2 * i + 1] << 16)
                    alias_a.append(v - (1 << 32) if v >> 31 else v)
                m = machine(mod, k={2: ALL}, zmm={3: pack16(OLD), 17: pack32(B)})
                m.step(dec(mod, [98,178,101,74,43,217])); self.assertEqual(m.zmm[3], model(alias_a, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack16(OLD), 3: pack32(A), 17: pack32(B)})
            m.step(dec(mod, [98,178,101,74,43,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [65535, 0, 65535, 65535, 0, 65535, 65535, 0, 0, 1, 0, 65535, 65535, 123, 456, 0, 12345, 0, 65534, 65535, 65535, 0, 0, 65535, 42, 0, 65535, 2, 65535, 17, 0, 30000])
            self.assertEqual(lanes[:8], [65535, 0, 65535, 65535, 0, 65535, 65535, 0])
            self.assertEqual(lanes[8], 0)
            m = machine(mod, k={2: ALL}, zmm={2: pack16(OLD), 3: pack32(A2), 17: pack32(B)})
            m.step(dec(mod, [98,178,101,74,43,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [65535, 65535, 0, 65535, 0, 65535, 65535, 0, 65535, 0, 1, 0, 65535, 123, 456, 0, 65535, 65534, 0, 12345, 65535, 0, 0, 65535, 0, 42, 2, 65535, 65535, 17, 0, 30000])
            m = machine(mod, k={2: 0}, zmm={2: pack16(OLD), 3: pack32(A), 17: pack32(B)})
            m.step(dec(mod, [98,178,101,74,43,209])); self.assertEqual(m.zmm[2], pack16(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack16(OLD), 3: pack32(A), 17: pack32(B)})
            m.step(dec(mod, [98,178,101,202,43,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 31}, zmm={2: pack16(OLD), 3: pack32(A), 17: pack32(B)})
            m.step(dec(mod, [98,178,101,74,43,209]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, 30000)
            self.assertEqual(m.zmm[2] & ((1 << 496) - 1), pack16(OLD) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
