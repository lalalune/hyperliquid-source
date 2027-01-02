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
def pack_q(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
IDX = [0, 9, 7, 8, 0xFFFFFFFFFFFFFFFA, 3, 15, 0x123456789ABCDEF4]
IDX2 = [15, 14, 13, 12, 11, 10, 9, 8]
T1 = [0x1000 + i for i in range(8)]
T2 = [0x2000 + i * 0x111 for i in range(8)]
def model(idx, t1, t2, mask, z):
    out = []
    for lane in range(8):
        v = idx[lane] & ((1 << 64) - 1)
        if mask >> lane & 1:
            out.append(t2[v & 7] if v >> 3 & 1 else t1[v & 7])
        elif z: out.append(0)
        else: out.append(v)
    return pack_q(out)
ALL = 0xFF
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,229,74,118,209],2,('x',17),50),([98,178,229,202,118,209],2,('x',17),58),([98,18,253,207,118,255],15,('x',31),15),([98,178,133,73,118,192],0,('x',16),241),([98,50,213,75,118,204],9,('x',20),83),([98,18,141,205,118,197],8,('x',29),237),([98,178,245,78,118,251],7,('x',19),22),([98,178,173,76,118,221],3,('x',21),164),([98,50,205,74,118,230],12,('x',22),98),([98,178,237,73,118,201],1,('x',17),33),([98,146,189,73,118,232],5,('x',24),129),([98,50,197,79,118,208],10,('x',16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermi2q", ("x", a), b, 8, cc, 6))
                base = [98,178,229,74,118,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,177),(1,179),(1,186),(2,101),(2,228),(2,230),(2,225),(3,72),(3,90),(3,66),(3,10),(3,42),(3,106),(4,119),(4,117),(4,125),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_q(IDX), 3: pack_q(T1), 17: pack_q(T2)})
                    m.step(dec(mod, [98,178,229,74,118,209]))
                    self.assertEqual(m.zmm[2], model(IDX, T1, T2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(IDX, T1, T2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_q(IDX), 3: pack_q(T1), 17: pack_q(T2)})
                    m.step(dec(mod, [98,178,229,202,118,209]))
                    self.assertEqual(m.zmm[2], model(IDX, T1, T2, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_q(IDX2), 0: pack_q(T1), 31: pack_q(T2)})
                m.step(dec(mod, [98,18,253,207,118,255])); self.assertEqual(m.zmm[15], model(IDX2, T1, T2, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack_q(IDX), 15: pack_q(T1), 16: pack_q(T2)})
                m.step(dec(mod, [98,178,133,73,118,192])); self.assertEqual(m.zmm[0], model(IDX, T1, T2, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack_q(IDX2), 5: pack_q(T1), 20: pack_q(T2)})
                m.step(dec(mod, [98,50,213,75,118,204])); self.assertEqual(m.zmm[9], model(IDX2, T1, T2, 0xAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_q(IDX), 14: pack_q(T1), 29: pack_q(T2)})
                m.step(dec(mod, [98,18,141,205,118,197])); self.assertEqual(m.zmm[8], model(IDX, T1, T2, ALL, 1))
                # dest aliases src1 table1 (zmm3): dest qwords are both indices and table1, read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack_q(IDX), 17: pack_q(T2)})
                m.step(dec(mod, [98,178,229,74,118,217])); self.assertEqual(m.zmm[3], model(IDX, IDX, T2, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_q(IDX), 3: pack_q(T1), 17: pack_q(T2)})
            m.step(dec(mod, [98,178,229,74,118,209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            # bit3 selects table, low3 qword, high index bits ignored
            self.assertEqual(lanes, [T1[0], T2[1], T1[7], T2[0], T2[2], T1[3], T2[7], T1[4]])
            m = machine(mod, k={2: 0}, zmm={2: pack_q(IDX), 3: pack_q(T1), 17: pack_q(T2)})
            m.step(dec(mod, [98,178,229,74,118,209])); self.assertEqual(m.zmm[2], pack_q(IDX))
            m = machine(mod, k={2: 0}, zmm={2: pack_q(IDX), 3: pack_q(T1), 17: pack_q(T2)})
            m.step(dec(mod, [98,178,229,202,118,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x80}, zmm={2: pack_q(IDX), 3: pack_q(T1), 17: pack_q(T2)})
            m.step(dec(mod, [98,178,229,74,118,209]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), T1[4])
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack_q(IDX) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
