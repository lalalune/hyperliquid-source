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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
DATA = [252645135, 305419896, 2863311530, 0, 4294967295, 2147483649, 324508639, 610839776, 286331153, 572662306, 858993459, 1145324612, 1431655765, 1717986918, 2004318071, 195948557]
DATA2 = [305419896, 252645135, 858993459, 3435973836, 195948557, 3735928559, 16843009, 2155905152, 4278255360, 16711935, 2779096485, 1515870810, 65535, 4294901760, 324508639, 610839776]
IDX = [4042322160, 2271560481, 1431655765, 4294967295, 0, 2147483646, 3970458656, 3684127519, 2290649224, 2576980377, 2863311530, 3149642683, 3435973836, 3722304989, 4008636142, 305419896]
OLD = [3233857728, 3250700737, 3267543746, 3284386755, 3301229764, 3318072773, 3334915782, 3351758791, 3368601800, 3385444809, 3402287818, 3419130827, 3435973836, 3452816845, 3469659854, 3486502863]
def model(data, idx, old, mask, z):
    out = []
    for i in range(16):
        if mask >> i & 1:
            out.append(data[i] | idx[i])
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
ALL = (1 << 16) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,177,101,74,235,209],2,("x",17),50),([98,177,101,202,235,209],2,("x",17),58),([98,17,125,207,235,255],15,("x",31),15),([98,177,5,73,235,192],0,("x",16),241),([98,49,85,75,235,204],9,("x",20),83),([98,17,13,205,235,197],8,("x",29),237),([98,177,117,78,235,251],7,("x",19),22),([98,177,45,76,235,221],3,("x",21),164),([98,49,77,74,235,230],12,("x",22),98),([98,177,109,73,235,201],1,("x",17),33),([98,145,61,73,235,232],5,("x",24),129),([98,49,69,79,235,208],10,("x",16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpord", ("x", a), b, 16, cc, 6))
                base = [98,177,101,74,235,209]
                bad = []
                for idx, val in [(1,241),(1,161),(1,178),(1,179),(1,176),(2,229),(2,97),(2,100),(2,102),(2,103),(3,42),(3,10),(3,106),(3,90),(3,66),(3,72),(4,0),(4,234),(4,236),(4,255),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0xF0F0]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(DATA), 17: pack(IDX)})
                    m.step(dec(mod, [98,177,101,74,235,209]))
                    self.assertEqual(m.zmm[2], model(DATA, IDX, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(DATA, IDX, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(DATA), 17: pack(IDX)})
                    m.step(dec(mod, [98,177,101,202,235,209]))
                    self.assertEqual(m.zmm[2], model(DATA, IDX, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(DATA2), 31: pack(IDX)})
                m.step(dec(mod, [98,17,125,207,235,255])); self.assertEqual(m.zmm[15], model(DATA2, IDX, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 15: pack(DATA), 16: pack(IDX)})
                m.step(dec(mod, [98,177,5,73,235,192])); self.assertEqual(m.zmm[0], model(DATA, IDX, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 5: pack(DATA2), 20: pack(IDX)})
                m.step(dec(mod, [98,49,85,75,235,204])); self.assertEqual(m.zmm[9], model(DATA2, IDX, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(DATA), 29: pack(IDX)})
                m.step(dec(mod, [98,17,13,205,235,197])); self.assertEqual(m.zmm[8], model(DATA, IDX, OLD, ALL, 1))
                # dest aliases data source: read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack(OLD), 17: pack(IDX)})
                m.step(dec(mod, [98,177,101,74,235,217])); self.assertEqual(m.zmm[3], model(OLD, IDX, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(DATA), 17: pack(IDX)})
            m.step(dec(mod, [98,177,101,74,235,209]))
            lanes = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes, [4294967295, 2541049721, 4294967295, 4294967295, 4294967295, 4294967295, 4294967295, 4294967295, 2576980377, 3149642683, 3149642683, 4294967295, 3722304989, 4294967295, 4294967295, 465434237])
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(DATA2), 17: pack(IDX)})
            m.step(dec(mod, [98,177,101,74,235,209]))
            lanes = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes, [4076140280, 2406436655, 2004318071, 4294967295, 195948557, 4294967295, 3987301665, 3684160415, 4287168392, 2583665151, 2947526575, 4227595259, 3435986943, 4294958557, 4294967295, 914161400])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(DATA), 17: pack(IDX)})
            m.step(dec(mod, [98,177,101,74,235,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(DATA), 17: pack(IDX)})
            m.step(dec(mod, [98,177,101,202,235,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={2: pack(OLD), 3: pack(DATA), 17: pack(IDX)})
            m.step(dec(mod, [98,177,101,74,235,209]))
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, 465434237)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
