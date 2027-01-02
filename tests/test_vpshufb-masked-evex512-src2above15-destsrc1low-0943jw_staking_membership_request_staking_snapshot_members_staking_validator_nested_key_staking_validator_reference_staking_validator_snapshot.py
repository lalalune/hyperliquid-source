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
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
TABLE = [0x40 + i for i in range(64)]
TABLE2 = [0xC0 - i for i in range(64)]
OLD = [0x20 + ((i * 5) & 0x3F) for i in range(64)]
IDX = [(i * 37 + 5) & 0xFF for i in range(64)]
IDX[:18] = [0, 1, 15, 16, 128, 255, 127, 31, 143, 14, 2, 30, 12, 18, 7, 23, 0, 15]
IDX[32] = 1
IDX[48] = 2
IDX2 = [(i * 53 + 200) & 0xFF for i in range(64)]
ALL = (1 << 64) - 1
def model(old, table, idx, mask, z):
    out = []
    for lane in range(64):
        if mask >> lane & 1:
            v = idx[lane] & 0xFF
            out.append(0 if v & 0x80 else table[(lane & ~15) | (v & 15)])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,101,74,0,209],2,('x',17),50),([98,178,101,202,0,209],2,('x',17),58),([98,18,125,207,0,255],15,('x',31),15),([98,178,5,73,0,192],0,('x',16),241),([98,50,85,75,0,204],9,('x',20),83),([98,18,13,205,0,197],8,('x',29),237),([98,178,117,78,0,251],7,('x',19),22),([98,178,45,76,0,221],3,('x',21),164),([98,50,77,74,0,230],12,('x',22),98),([98,178,109,73,0,201],1,('x',17),33),([98,146,61,73,0,232],5,('x',24),129),([98,50,69,79,0,208],10,('x',16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpshufb", ("x", a), b, 1, cc, 6))
                base = [98,178,101,74,0,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,177),(1,179),(1,176),(2,229),(2,100),(2,102),(2,103),(2,97),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,127),(4,125),(4,255),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1 << 63) | 1, 0xFF, 0xFF00000000000000, 0x0F0F0F0F0F0F0F0F]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(TABLE), 17: pack(IDX)})
                    m.step(dec(mod, [98,178,101,74,0,209]))
                    self.assertEqual(m.zmm[2], model(OLD, TABLE, IDX, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(OLD, TABLE, IDX, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(TABLE), 17: pack(IDX)})
                    m.step(dec(mod, [98,178,101,202,0,209]))
                    self.assertEqual(m.zmm[2], model(OLD, TABLE, IDX, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(TABLE2), 31: pack(IDX2)})
                m.step(dec(mod, [98,18,125,207,0,255])); self.assertEqual(m.zmm[15], model(OLD, TABLE2, IDX2, ALL, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={0: pack(OLD), 15: pack(TABLE), 16: pack(IDX)})
                m.step(dec(mod, [98,178,5,73,0,192])); self.assertEqual(m.zmm[0], model(OLD, TABLE, IDX, 0x5555555555555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={9: pack(OLD), 5: pack(TABLE2), 20: pack(IDX2)})
                m.step(dec(mod, [98,50,85,75,0,204])); self.assertEqual(m.zmm[9], model(OLD, TABLE2, IDX2, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(TABLE), 29: pack(IDX2)})
                m.step(dec(mod, [98,18,13,205,0,197])); self.assertEqual(m.zmm[8], model(OLD, TABLE, IDX2, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack(TABLE), 17: pack(IDX)})
                m.step(dec(mod, [98,178,101,74,0,217])); self.assertEqual(m.zmm[3], model(TABLE, TABLE, IDX, ALL, 0))
                m = machine(mod, k={2: 0x0F0F0F0F0F0F0F0F}, zmm={3: pack(TABLE), 17: pack(IDX)})
                m.step(dec(mod, [98,178,101,74,0,217])); self.assertEqual(m.zmm[3], model(TABLE, TABLE, IDX, 0x0F0F0F0F0F0F0F0F, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(TABLE), 17: pack(IDX)})
            m.step(dec(mod, [98,178,101,74,0,209]))
            lanes = [(m.zmm[2] >> (8 * i)) & 0xFF for i in range(64)]
            self.assertEqual(lanes[:18], [0x40, 0x41, 0x4F, 0x40, 0, 0, 0x4F, 0x4F, 0, 0x4E, 0x42, 0x4E, 0x4C, 0x42, 0x47, 0x47, 0x50, 0x5F])
            self.assertEqual(lanes[32], 0x61)
            self.assertEqual(lanes[48], 0x72)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(TABLE), 17: pack(IDX)})
            m.step(dec(mod, [98,178,101,74,0,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(TABLE), 17: pack(IDX)})
            m.step(dec(mod, [98,178,101,202,0,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 63}, zmm={2: pack(OLD), 3: pack(TABLE), 17: pack(IDX)})
            m.step(dec(mod, [98,178,101,74,0,209]))
            self.assertEqual(m.zmm[2] & ((1 << 504) - 1), pack(OLD) & ((1 << 504) - 1))
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, (model(OLD, TABLE, IDX, ALL, 0) >> 504) & 0xFF)
if __name__ == "__main__": unittest.main()
