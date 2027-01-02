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
A = [2, -3, 1 << 62, -(1 << 63), 1 << 32, 0xFFFFFFFF, -1, 123456789]
B = [3, 7, 4, -1, 1 << 32, 2, -(1 << 63), 987654321]
OLD = [(0xA500000000000000 + i) & ((1 << 64) - 1) for i in range(8)]
def model(a, b, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append((a[lane] * b[lane]) & ((1 << 64) - 1))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
ALL = (1 << 8) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,221,66,64,204], 17, ('x', 4), 322), ([98,226,221,194,64,204], 17, ('x', 4), 330), ([98,226,253,65,64,192], 16, ('x', 0), 257), ([98,66,133,199,64,255], 31, ('x', 15), 511), ([98,66,149,69,64,193], 24, ('x', 9), 469), ([98,226,245,67,64,226], 20, ('x', 2), 275), ([98,194,181,196,64,211], 18, ('x', 11), 412), ([98,226,237,70,64,255], 23, ('x', 7), 294), ([98,66,205,193,64,230], 28, ('x', 14), 361), ([98,194,141,71,64,216], 19, ('x', 8), 487), ([98,98,213,194,64,211], 26, ('x', 3), 346), ([98,66,165,69,64,244], 30, ('x', 12), 437)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmullq", ("x", a), b, 64, cc, 6))
                base = [98,226,221,66,64,204]
                bad = []
                for idx, val in [(1,242),(1,162),(1,227),(1,225),(1,224),(2,93),(2,220),(2,222),(2,223),(2,217),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,65),(4,0),(4,63),(5,76),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, (1 << 7) | 1, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(A), 4: pack(B)})
                    m.step(dec(mod, [98,226,221,66,64,204]))
                    self.assertEqual(m.zmm[17], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(A), 4: pack(B)})
                    m.step(dec(mod, [98,226,221,194,64,204]))
                    self.assertEqual(m.zmm[17], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack(OLD), 15: pack(B)})
                m.step(dec(mod, [98,66,133,199,64,255])); self.assertEqual(m.zmm[31], model(OLD, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={16: pack(OLD), 0: pack(B)})
                m.step(dec(mod, [98,226,253,65,64,192])); self.assertEqual(m.zmm[16], model(OLD, B, OLD, 0x55, 0))
                m = machine(mod, k={5: 0xAA}, zmm={24: pack(OLD), 29: pack(A), 9: pack(B)})
                m.step(dec(mod, [98,66,149,69,64,193])); self.assertEqual(m.zmm[24], model(A, B, OLD, 0xAA, 0))
                # dest aliases src1 (zmm17): src1 read before write
                m = machine(mod, k={2: ALL}, zmm={17: pack(A), 4: pack(B)})
                m.step(dec(mod, [98,226,245,66,64,204])); self.assertEqual(m.zmm[17], model(A, B, A, ALL, 0))
                m = machine(mod, k={2: 0xAA}, zmm={17: pack(A), 4: pack(B)})
                m.step(dec(mod, [98,226,245,66,64,204])); self.assertEqual(m.zmm[17], model(A, B, A, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={17: pack(OLD), 20: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,226,221,66,64,204]))
            lanes = [(m.zmm[17] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            # 2*3, -3*7, 2^62*4 wraps to 0, INT64_MIN*-1 wraps to INT64_MIN,
            # 2^32*2^32 wraps to 0, 0xFFFFFFFF*2, -1*INT64_MIN wraps to INT64_MIN
            self.assertEqual(lanes[:7], [6, (-21) & ((1 << 64) - 1), 0, 1 << 63, 0, 0x1FFFFFFFE, 1 << 63])
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,226,221,66,64,204])); self.assertEqual(m.zmm[17], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,226,221,194,64,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1 << 7}, zmm={17: pack(OLD), 20: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,226,221,66,64,204]))
            self.assertEqual((m.zmm[17] >> 448) & ((1 << 64) - 1), (A[7] * B[7]) & ((1 << 64) - 1))
            self.assertEqual(m.zmm[17] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
