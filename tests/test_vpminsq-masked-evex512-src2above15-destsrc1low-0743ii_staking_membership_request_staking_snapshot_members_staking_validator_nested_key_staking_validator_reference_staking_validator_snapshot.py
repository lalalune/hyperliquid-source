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
A = [0, 1, (1 << 64) - 1, 1 << 63, 12345, (1 << 63) + 5, 999, (1 << 64) - 2]
A2 = [5, (1 << 64) - 1, 0, 7, (1 << 63) - 1, 1 << 63, 1000, 3]
B = [1, 0, 1 << 63, (1 << 64) - 1, 12344, (1 << 63) + 6, 1000, 5]
OLD = [0x1111111111111111, 0x2222222222222222, 0x3333333333333333, 0x4444444444444444, 0x5555555555555555, 0x6666666666666666, 0x7777777777777777, 0x0123456789ABCDEF]
def model(a, b, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1: out.append(min(a[i] - (1 << 64) if a[i] >> 63 else a[i], b[i] - (1 << 64) if b[i] >> 63 else b[i]) & ((1 << 64) - 1))
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
ALL = 0xFF
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 229, 74, 57, 209], 2, ('x', 17), 50), ([98, 178, 229, 202, 57, 209], 2, ('x', 17), 58), ([98, 18, 253, 207, 57, 255], 15, ('x', 31), 15), ([98, 178, 133, 73, 57, 192], 0, ('x', 16), 241), ([98, 50, 213, 75, 57, 204], 9, ('x', 20), 83), ([98, 18, 141, 205, 57, 197], 8, ('x', 29), 237), ([98, 178, 245, 78, 57, 251], 7, ('x', 19), 22), ([98, 178, 173, 76, 57, 221], 3, ('x', 21), 164), ([98, 50, 205, 74, 57, 230], 12, ('x', 22), 98), ([98, 178, 237, 73, 57, 201], 1, ('x', 17), 33), ([98, 146, 189, 73, 57, 232], 5, ('x', 24), 129), ([98, 50, 197, 79, 57, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpminsq", ("x", a), b, 64, cc, 6))
                base = [98,178,229,74,57,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,177),(1,179),(1,176),(2,101),(2,228),(2,230),(2,231),(2,225),(3,72),(3,66),(3,90),(3,10),(3,42),(3,106),(4,56),(4,58),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C, 0xFF00]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,178,229,74,57,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,178,229,202,57,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(A2), 31: pack(B)})
                m.step(dec(mod, [98,18,253,207,57,255])); self.assertEqual(m.zmm[15], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 15: pack(A), 16: pack(B)})
                m.step(dec(mod, [98,178,133,73,57,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 5: pack(A2), 20: pack(B)})
                m.step(dec(mod, [98,50,213,75,57,204])); self.assertEqual(m.zmm[9], model(A2, B, OLD, 0xAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(A), 29: pack(B)})
                m.step(dec(mod, [98,18,141,205,57,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack(OLD), 17: pack(B)})
                m.step(dec(mod, [98,178,229,74,57,217])); self.assertEqual(m.zmm[3], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,229,74,57,209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [0, 0, 9223372036854775808, 9223372036854775808, 12344, 9223372036854775813, 999, 18446744073709551614])
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B)})
            m.step(dec(mod, [98,178,229,74,57,209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [1, 18446744073709551615, 9223372036854775808, 18446744073709551615, 12344, 9223372036854775808, 1000, 3])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,229,74,57,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,229,202,57,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 7}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,229,74,57,209]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), 18446744073709551614)
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
