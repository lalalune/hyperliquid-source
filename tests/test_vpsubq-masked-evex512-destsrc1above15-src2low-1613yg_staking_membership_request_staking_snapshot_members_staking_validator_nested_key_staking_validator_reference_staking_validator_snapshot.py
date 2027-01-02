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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
A = [0, 1, 10, 0xFFFFFFFFFFFFFFFF, 0x8000000000000000, 123456789012345, 5, 0xDEADBEEFCAFEBABE]
B = [1, 1, 3, 1, 0x8000000000000001, 123456789012346, 0xFFFFFFFFFFFFFFFF, 0x1111111111111111]
OLD = [(0xA500000000000000 + i) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
def model(a, b, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append((a[lane] - b[lane]) & 0xFFFFFFFFFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
ALL = (1 << 8) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,221,66,251,204], 17, ('x', 4), 322), ([98,225,221,194,251,204], 17, ('x', 4), 330), ([98,225,253,65,251,192], 16, ('x', 0), 257), ([98,65,133,199,251,255], 31, ('x', 15), 511), ([98,65,149,69,251,193], 24, ('x', 9), 469), ([98,225,245,67,251,226], 20, ('x', 2), 275), ([98,193,181,196,251,211], 18, ('x', 11), 412), ([98,225,237,70,251,255], 23, ('x', 7), 294), ([98,65,205,193,251,230], 28, ('x', 14), 361), ([98,193,141,71,251,216], 19, ('x', 8), 487), ([98,97,213,194,251,211], 26, ('x', 3), 346), ([98,65,165,69,251,244], 30, ('x', 12), 437)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsubq", ("x", a), b, 64, cc, 6))
                base = [98,225,221,66,251,204]
                bad = []
                for idx, val in [(1,161),(1,241),(1,224),(1,226),(1,227),(2,93),(2,220),(2,222),(2,223),(2,217),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,250),(4,252),(4,0),(5,76),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, (1 << 7) | 1, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(A), 4: pack(B)})
                    m.step(dec(mod, [98,225,221,66,251,204]))
                    self.assertEqual(m.zmm[17], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(A), 4: pack(B)})
                    m.step(dec(mod, [98,225,221,194,251,204]))
                    self.assertEqual(m.zmm[17], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack(A), 15: pack(B)})
                m.step(dec(mod, [98,65,133,199,251,255])); self.assertEqual(m.zmm[31], model(A, B, A, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={16: pack(A), 0: pack(B)})
                m.step(dec(mod, [98,225,253,65,251,192])); self.assertEqual(m.zmm[16], model(A, B, A, 0x55, 0))
                m = machine(mod, k={5: 0xAA}, zmm={24: pack(OLD), 29: pack(A), 9: pack(B)})
                m.step(dec(mod, [98,65,149,69,251,193])); self.assertEqual(m.zmm[24], model(A, B, OLD, 0xAA, 0))
                m = machine(mod, k={2: ALL}, zmm={17: pack(A), 4: pack(B)})
                m.step(dec(mod, [98,225,245,66,251,204])); self.assertEqual(m.zmm[17], model(A, B, A, ALL, 0))
                m = machine(mod, k={2: 0xAA}, zmm={17: pack(A), 4: pack(B)})
                m.step(dec(mod, [98,225,245,66,251,204])); self.assertEqual(m.zmm[17], model(A, B, A, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={17: pack(OLD), 20: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,225,221,66,251,204]))
            lanes = [(m.zmm[17] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
            self.assertEqual(lanes[:6], [0xFFFFFFFFFFFFFFFF, 0, 7, 0xFFFFFFFFFFFFFFFE, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF])
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,225,221,66,251,204])); self.assertEqual(m.zmm[17], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,225,221,194,251,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1 << 7}, zmm={17: pack(OLD), 20: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,225,221,66,251,204]))
            self.assertEqual((m.zmm[17] >> 448) & 0xFFFFFFFFFFFFFFFF, (A[7] - B[7]) & 0xFFFFFFFFFFFFFFFF)
            self.assertEqual(m.zmm[17] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
