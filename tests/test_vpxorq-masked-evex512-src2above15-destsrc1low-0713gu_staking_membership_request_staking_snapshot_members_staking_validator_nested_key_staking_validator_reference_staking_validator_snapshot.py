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
A = [81985529216486895, 18364758544493064720, 9223372036854775809, 9223372036854775807, 12297829382473034410, 6148914691236517205, 4294967295, 18446744069414584320]
A2 = [18446744073709551615, 0, 9223372036854775808, 9223372036854775807, 1311768467463790320, 1085102592571150095, 17361641481138401520, 16045690984503098046]
B = [17361641481138401520, 1085102592571150095, 18446744073709551615, 81985529216486895, 6148914691236517205, 12297829382473034410, 18374966859414961920, 71777214294589695]
OLD = [11936128518282651045, 6510615555426900570, 1229782938247303441, 2459565876494606882, 3689348814741910323, 4919131752989213764, 7378697629483820646, 8608480567731124087]
def model(a, b, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1: out.append(a[i] ^ b[i])
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
ALL = (1 << 8) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,177,229,74,239,209],2,("x",17),50),([98,177,229,202,239,209],2,("x",17),58),([98,17,253,207,239,255],15,("x",31),15),([98,177,133,73,239,192],0,("x",16),241),([98,49,213,75,239,204],9,("x",20),83),([98,17,141,205,239,197],8,("x",29),237),([98,177,245,78,239,251],7,("x",19),22),([98,177,173,76,239,221],3,("x",21),164),([98,49,205,74,239,230],12,("x",22),98),([98,177,237,73,239,201],1,("x",17),33),([98,145,189,73,239,232],5,("x",24),129),([98,49,197,79,239,208],10,("x",16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpxorq", ("x", a), b, 64, cc, 6))
                base = [98,177,229,74,239,209]
                bad = []
                for idx, val in [(1,241),(1,161),(1,178),(1,176),(1,179),(2,101),(2,225),(2,228),(2,230),(2,231),(3,72),(3,10),(3,26),(3,106),(3,90),(3,66),(4,238),(4,240),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x5A]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,229,74,239,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,229,202,239,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(A2), 31: pack(B)})
                m.step(dec(mod, [98,17,253,207,239,255])); self.assertEqual(m.zmm[15], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 15: pack(A), 16: pack(B)})
                m.step(dec(mod, [98,177,133,73,239,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 5: pack(A2), 20: pack(B)})
                m.step(dec(mod, [98,49,213,75,239,204])); self.assertEqual(m.zmm[9], model(A2, B, OLD, 0xAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(A), 29: pack(B)})
                m.step(dec(mod, [98,17,141,205,239,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack(OLD), 17: pack(B)})
                m.step(dec(mod, [98,177,229,74,239,217])); self.assertEqual(m.zmm[3], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,229,74,239,209]))
            lanes = [(m.zmm[2] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
            self.assertEqual(lanes, [17425471045407292703, 17425471045407292703, 9223372036854775806, 9141386507638288912, 18446744073709551615, 18446744073709551615, 18374966855153418495, 18374966855153418495])
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B)})
            m.step(dec(mod, [98,177,229,74,239,209]))
            lanes = [(m.zmm[2] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
            self.assertEqual(lanes, [1085102592571150095, 1085102592571150095, 9223372036854775807, 9141386507638288912, 5143395744730418085, 11936128518282651045, 1148435428713435120, 16020075803828140609])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,229,74,239,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,229,202,239,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 7}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,229,74,239,209]))
            self.assertEqual((m.zmm[2] >> 448) & 0xFFFFFFFFFFFFFFFF, 18374966855153418495)
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
