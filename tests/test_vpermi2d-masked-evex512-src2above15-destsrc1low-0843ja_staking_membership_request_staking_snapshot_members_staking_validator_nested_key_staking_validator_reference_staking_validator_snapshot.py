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
def pack_dwords(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
A = [0xA0000000 + i for i in range(16)]
A2 = [0xC1000000 + 7 * i for i in range(16)]
B = [0xB0000000 + i for i in range(16)]
IDX = [0, 15, 16, 31, 1, 17, 30, 14, 32, 48, 0xFFFFFFE5, 0x1234561F, 8, 24, 7, 23]
IDX2 = [31, 0, 17, 2, 46, 33, 12, 28, 5, 21, 63, 40, 9, 25, 15, 16]
def model(a, b, idx, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            index = idx[lane] & 0xFFFFFFFF
            out.append((b if index >> 4 & 1 else a)[index & 15])
        elif z: out.append(0)
        else: out.append(idx[lane] & 0xFFFFFFFF)
    return pack_dwords(out)
ALL = (1 << 16) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,101,74,118,209], 2, ('x',17), 50), ([98,178,101,202,118,209], 2, ('x',17), 58), ([98,18,125,207,118,255], 15, ('x',31), 15), ([98,178,5,73,118,192], 0, ('x',16), 241), ([98,50,85,75,118,204], 9, ('x',20), 83), ([98,18,13,205,118,197], 8, ('x',29), 237), ([98,178,117,78,118,251], 7, ('x',19), 22), ([98,178,45,76,118,221], 3, ('x',21), 164), ([98,50,77,74,118,230], 12, ('x',22), 98), ([98,178,109,73,118,201], 1, ('x',17), 33), ([98,146,61,73,118,232], 5, ('x',24), 129), ([98,50,69,79,118,208], 10, ('x',16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermi2d", ("x", a), b, 16, cc, 6))
                base = [98,178,101,74,118,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,177),(1,179),(1,176),(2,229),(2,97),(2,100),(2,102),(2,103),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,119),(4,117),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0x0FF0]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_dwords(IDX), 3: pack_dwords(A), 17: pack_dwords(B)})
                    m.step(dec(mod, [98,178,101,74,118,209]))
                    self.assertEqual(m.zmm[2], model(A, B, IDX, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, IDX, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_dwords(IDX), 3: pack_dwords(A), 17: pack_dwords(B)})
                    m.step(dec(mod, [98,178,101,202,118,209]))
                    self.assertEqual(m.zmm[2], model(A, B, IDX, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_dwords(IDX2), 0: pack_dwords(A2), 31: pack_dwords(B)})
                m.step(dec(mod, [98,18,125,207,118,255])); self.assertEqual(m.zmm[15], model(A2, B, IDX2, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack_dwords(IDX), 15: pack_dwords(A), 16: pack_dwords(B)})
                m.step(dec(mod, [98,178,5,73,118,192])); self.assertEqual(m.zmm[0], model(A, B, IDX, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack_dwords(IDX2), 5: pack_dwords(A2), 20: pack_dwords(B)})
                m.step(dec(mod, [98,50,85,75,118,204])); self.assertEqual(m.zmm[9], model(A2, B, IDX2, 0xAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_dwords(IDX), 14: pack_dwords(A), 29: pack_dwords(B)})
                m.step(dec(mod, [98,18,13,205,118,197])); self.assertEqual(m.zmm[8], model(A, B, IDX, ALL, 1))
                # dest aliases src1 table (zmm3): table read before write, indices are table dwords
                m = machine(mod, k={2: ALL}, zmm={3: pack_dwords(IDX), 17: pack_dwords(B)})
                m.step(dec(mod, [98,178,101,74,118,217])); self.assertEqual(m.zmm[3], model(IDX, B, IDX, ALL, 0))
                m = machine(mod, k={2: 0xAAAA}, zmm={3: pack_dwords(IDX), 17: pack_dwords(B)})
                m.step(dec(mod, [98,178,101,74,118,217])); self.assertEqual(m.zmm[3], model(IDX, B, IDX, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_dwords(IDX), 3: pack_dwords(A), 17: pack_dwords(B)})
            m.step(dec(mod, [98,178,101,74,118,209]))
            lanes = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            # 0->A0 15->A15 16->B0 31->B15; high index bits ignored (32->A0, 48->B0)
            self.assertEqual(lanes[:10], [A[0], A[15], B[0], B[15], A[1], B[1], B[14], A[14], A[0], B[0]])
            self.assertEqual(lanes[10], A[5]); self.assertEqual(lanes[11], B[15])
            m = machine(mod, k={2: 0}, zmm={2: pack_dwords(IDX), 3: pack_dwords(A), 17: pack_dwords(B)})
            m.step(dec(mod, [98,178,101,74,118,209])); self.assertEqual(m.zmm[2], pack_dwords(IDX))
            m = machine(mod, k={2: 0}, zmm={2: pack_dwords(IDX), 3: pack_dwords(A), 17: pack_dwords(B)})
            m.step(dec(mod, [98,178,101,202,118,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={2: pack_dwords(IDX), 3: pack_dwords(A), 17: pack_dwords(B)})
            m.step(dec(mod, [98,178,101,74,118,209]))
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, B[7])
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack_dwords(IDX) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
