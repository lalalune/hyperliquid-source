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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
A = [9223372036854775808, 18446744073709551615, 0, 3, 18446744073709551614, 1311768467463790320, 4294967296, 9223372036854775807]
A2 = [18446744073709551613, 5, 4611686018427387904, 13835058055282163712, 4294967295, 18446744069414584320, 1234567890123456789, 18446744072721897295]
B = [18446744073709551615, 18446744073709551615, 12345, 18446744073709551609, 4611686018427387904, 16, 4294967297, 2]
OLD = [81985529216486895, 18364758544493064720, 1229801703532086340, 6148933456521300104, 11068065209510513868, 15987196962499657728, 1089357896855742840, 9833440827789222417]
def s64(x):
    x &= (1 << 64) - 1
    return x - (1 << 64) if x >> 63 else x
def model(a, b, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1: out.append((s64(a[i]) * s64(b[i])) & ((1 << 64) - 1))
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
ALL = 0xFF
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 229, 74, 64, 209], 2, ('x', 17), 50), ([98, 178, 229, 202, 64, 209], 2, ('x', 17), 58), ([98, 18, 253, 207, 64, 255], 15, ('x', 31), 15), ([98, 178, 133, 73, 64, 192], 0, ('x', 16), 241), ([98, 50, 213, 75, 64, 204], 9, ('x', 20), 83), ([98, 18, 141, 205, 64, 197], 8, ('x', 29), 237), ([98, 178, 245, 78, 64, 251], 7, ('x', 19), 22), ([98, 178, 173, 76, 64, 221], 3, ('x', 21), 164), ([98, 50, 205, 74, 64, 230], 12, ('x', 22), 98), ([98, 178, 237, 73, 64, 201], 1, ('x', 17), 33), ([98, 146, 189, 73, 64, 232], 5, ('x', 24), 129), ([98, 50, 197, 79, 64, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmullq", ("x", a), b, 64, cc, 6))
                base = [98,178,229,74,64,209]
                bad = []
                for idx, val in [(1,162),(1,177),(1,179),(1,176),(1,242),(2,101),(2,225),(2,228),(2,230),(2,231),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,65),(4,63),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C, 0x01, 0x80]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,178,229,74,64,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,178,229,202,64,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B)})
                    m.step(dec(mod, [98,178,229,74,64,209]))
                    self.assertEqual(m.zmm[2], model(A2, B, OLD, mask, 0), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(A2), 31: pack(B)})
                m.step(dec(mod, [98,18,253,207,64,255])); self.assertEqual(m.zmm[15], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 15: pack(A), 16: pack(B)})
                m.step(dec(mod, [98,178,133,73,64,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 5: pack(A2), 20: pack(B)})
                m.step(dec(mod, [98,50,213,75,64,204])); self.assertEqual(m.zmm[9], model(A2, B, OLD, 0xAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(A), 29: pack(B)})
                m.step(dec(mod, [98,18,141,205,64,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack(OLD), 17: pack(B)})
                m.step(dec(mod, [98,178,229,74,64,217])); self.assertEqual(m.zmm[3], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,229,74,64,209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [9223372036854775808, 1, 0, 18446744073709551595, 9223372036854775808, 2541551405711093504, 4294967296, 18446744073709551614])
            self.assertEqual(lanes[0], 1 << 63)  # INT64_MIN * -1 wraps
            self.assertEqual(lanes[1], 1)
            self.assertEqual(lanes[2], 0)
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B)})
            m.step(dec(mod, [98,178,229,74,64,209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [3, 18446744073709551611, 4611686018427387904, 13835058055282163712, 13835058055282163712, 18446744004990074880, 10307492741632327957, 18446744071734242974])
            self.assertEqual(lanes[2], 4611686018427387904)
            wrap_a = [1 << 63, (1 << 32), (1 << 64) - 1, 0, 1, 1 << 63, 3, (1 << 63) - 1]
            wrap_b = [2, 1 << 32, (1 << 64) - 1, (1 << 64) - 1, (1 << 64) - 1, 1 << 63, (1 << 64) - 3, 2]
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(wrap_a), 17: pack(wrap_b)})
            m.step(dec(mod, [98,178,229,74,64,209]))
            self.assertEqual(m.zmm[2], model(wrap_a, wrap_b, OLD, ALL, 0))
            wl = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(wl[:3], [0, 0, 1])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,229,74,64,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,229,202,64,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 7}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,229,74,64,209]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), 18446744073709551614)
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
