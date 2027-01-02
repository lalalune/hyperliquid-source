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
A = [-9223372036854775808, -256, -8, -1, 0, 1, 4611686018427387904, 9223372036854775807]
A2 = [-1234567890123456789, 1234567890123456789, -2, 9223372036854775807, -9223372036854775808, -100, 100, -1]
B = [0, 1, 63, 64, 0, 1, 63, 64]
B2 = [18446744073709551615, 9223372036854775808, 64, 63, 1, 3, 2, 0]
OLD = [1229782938247303441, 2459565876494606882, 3689348814741910323, 4919131752989213764, 6148914691236517205, 7378697629483820646, 8608480567731124087, 9838263505978427528]
def model(a, b, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1: out.append(a[i] >> (63 if b[i] > 63 else b[i]))
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
ALL = 0xFF
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 229, 74, 70, 209], 2, ('x', 17), 50), ([98, 178, 229, 202, 70, 209], 2, ('x', 17), 58), ([98, 18, 253, 207, 70, 255], 15, ('x', 31), 15), ([98, 178, 133, 73, 70, 192], 0, ('x', 16), 241), ([98, 50, 213, 75, 70, 204], 9, ('x', 20), 83), ([98, 18, 141, 205, 70, 197], 8, ('x', 29), 237), ([98, 178, 245, 78, 70, 251], 7, ('x', 19), 22), ([98, 178, 173, 76, 70, 221], 3, ('x', 21), 164), ([98, 50, 205, 74, 70, 230], 12, ('x', 22), 98), ([98, 178, 237, 73, 70, 201], 1, ('x', 17), 33), ([98, 146, 189, 73, 70, 232], 5, ('x', 24), 129), ([98, 50, 197, 79, 70, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsravq", ("x", a), b, 8, cc, 6))
                base = [98,178,229,74,70,209]
                bad = []
                for idx, val in [(1, 242), (1, 162), (1, 177), (1, 176), (1, 179), (1, 186), (2, 101), (2, 225), (2, 228), (2, 230), (2, 231), (3, 72), (3, 90), (3, 66), (3, 10), (3, 42), (3, 106), (4, 69), (4, 71), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    for src, cnt in [(A, B), (A2, B2)]:
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(src), 17: pack(cnt)})
                        m.step(dec(mod, [98,178,229,74,70,209]))
                        self.assertEqual(m.zmm[2], model(src, cnt, OLD, mask, 0), hex(mask))
                        self.assertEqual(m.xmm[2], model(src, cnt, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(src), 17: pack(cnt)})
                        m.step(dec(mod, [98,178,229,202,70,209]))
                        self.assertEqual(m.zmm[2], model(src, cnt, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(A2), 31: pack(B2)})
                m.step(dec(mod, [98,18,253,207,70,255])); self.assertEqual(m.zmm[15], model(A2, B2, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 15: pack(A), 16: pack(B)})
                m.step(dec(mod, [98,178,133,73,70,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 5: pack(A2), 20: pack(B2)})
                m.step(dec(mod, [98,50,213,75,70,204])); self.assertEqual(m.zmm[9], model(A2, B2, OLD, 0xAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(A), 29: pack(B)})
                m.step(dec(mod, [98,18,141,205,70,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                # alias dest == src1 (zmm3), counts in zmm17
                m = machine(mod, k={2: ALL}, zmm={3: pack(A), 17: pack(B)})
                m.step(dec(mod, [98,178,229,74,70,217])); self.assertEqual(m.zmm[3], model(A, B, A, ALL, 0))
                # alias dest == src1 with merging mask: clear lanes keep old dest (=src1)
                m = machine(mod, k={2: 0x55}, zmm={3: pack(A), 17: pack(B)})
                m.step(dec(mod, [98,178,229,74,70,217])); self.assertEqual(m.zmm[3], model(A, B, A, 0x55, 0))
    def test_anchors(self):
        for mod in MODULES:
            def lanes(m, idx=2):
                return [((m.zmm[idx] >> (64 * i)) & ((1 << 64) - 1)) - ((1 << 64) if (m.zmm[idx] >> (64 * i + 63)) & 1 else 0) for i in range(8)]
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,229,74,70,209]))
            self.assertEqual(lanes(m), [-9223372036854775808, -128, -1, -1, 0, 0, 0, 0])
            # neg count0 / count1 / count63 / count64 sign-fill; pos count0/1/63/64
            self.assertEqual(lanes(m)[:4], [-9223372036854775808, -128, -1, -1])
            self.assertEqual(lanes(m)[4:], [0, 0, 0, 0])
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B2)})
            m.step(dec(mod, [98,178,229,74,70,209]))
            self.assertEqual(lanes(m), [-1, 0, -1, 0, -4611686018427387904, -13, 25, -1])
            # huge counts: negative sign-fills to -1, positive to 0 (not count mod 64)
            self.assertEqual(lanes(m)[0], -1); self.assertEqual(lanes(m)[1], 0); self.assertEqual(lanes(m)[2], -1)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,229,74,70,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,229,202,70,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x80}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,229,74,70,209]))
            self.assertEqual(lanes(m)[7], 0)
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
