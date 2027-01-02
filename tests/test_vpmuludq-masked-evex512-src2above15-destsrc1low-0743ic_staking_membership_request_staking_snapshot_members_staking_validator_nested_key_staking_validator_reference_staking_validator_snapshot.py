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
A = [12297829383904690175, 1229782937960972288, 18446744069414584321, 6148914691952345088, 11150031900141442680, 1311768469162688510, 18446462598732906496, 9223372039002259455]
A2 = [2459565875921944578, 3689348816030400512, 4919131756138856447, 7378697632060801023, 8608480565726806016, 9838263503687778307, 11068046441648825157, 13527612321865662462]
B = [14757395259826634751, 15987178197787607039, 17216961135748579327, 1229801702673088514, 3689367581191102192, 6148933458811944959, 8608499330438987776, 11068065208508350463]
OLD = [81985529216486895, 18364758544493064720, 12297829382473034410, 6148914691236517205, 1229782938533634594, 3689348815028241476, 6148933456521300104, 11068065209510513868]
def model(a, b, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1: out.append((a[i] & 0xFFFFFFFF) * (b[i] & 0xFFFFFFFF))
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
ALL = 0xFF
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,177,229,74,244,209], 2, ('x', 17), 50), ([98,177,229,202,244,209], 2, ('x', 17), 58), ([98,17,253,207,244,255], 15, ('x', 31), 15), ([98,177,133,73,244,192], 0, ('x', 16), 241), ([98,49,213,75,244,204], 9, ('x', 20), 83), ([98,17,141,205,244,197], 8, ('x', 29), 237), ([98,177,245,78,244,251], 7, ('x', 19), 22), ([98,177,173,76,244,221], 3, ('x', 21), 164), ([98,49,205,74,244,230], 12, ('x', 22), 98), ([98,177,237,73,244,201], 1, ('x', 17), 33), ([98,145,189,73,244,232], 5, ('x', 24), 129), ([98,49,197,79,244,208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmuludq", ("x", a), b, 64, cc, 6))
                base = [98,177,229,74,244,209]
                bad = []
                for idx, val in [(1,161),(1,176),(1,178),(1,179),(1,241),(2,101),(2,225),(2,228),(2,230),(2,231),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,245),(4,243),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,229,74,244,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,229,202,244,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(A2), 31: pack(B)})
                m.step(dec(mod, [98,17,253,207,244,255])); self.assertEqual(m.zmm[15], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 15: pack(A), 16: pack(B)})
                m.step(dec(mod, [98,177,133,73,244,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 5: pack(A2), 20: pack(B)})
                m.step(dec(mod, [98,49,213,75,244,204])); self.assertEqual(m.zmm[9], model(A2, B, OLD, 0xAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(A), 29: pack(B)})
                m.step(dec(mod, [98,17,141,205,244,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack(OLD), 17: pack(B)})
                m.step(dec(mod, [98,177,229,74,244,217])); self.assertEqual(m.zmm[3], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,229,74,244,209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [0xFFFFFFFE00000001, 0, 0xFFFFFFFF, 0x100000000, 0x0B00EA4E242D2080, 0xFFFFFFFD00000002, 0x100000000, 0x3FFFFFFF00000001])
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B)})
            m.step(dec(mod, [98,177,229,74,244,209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [0x1FFFFFFFE, 0x7FFFFFFF80000000, 0xFFFFFFFE00000001, 0x1FFFFFFFE, 0, 0x2FFFFFFFD, 0x123450000, 0x7FFFFFFE00000002])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,229,74,244,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,229,202,244,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x80}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,229,74,244,209]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), 0x3FFFFFFF00000001)
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
