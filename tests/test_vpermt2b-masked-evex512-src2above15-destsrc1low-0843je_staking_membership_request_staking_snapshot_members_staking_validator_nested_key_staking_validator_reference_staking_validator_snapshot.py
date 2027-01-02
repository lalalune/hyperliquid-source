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
def pack_bytes(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
T1 = [(i * 3 + 1) & 0xFF for i in range(64)]
T2 = [(255 - i * 2) & 0xFF for i in range(64)]
INDEX = [(i * 37 + 11) & 0xFF for i in range(64)]
INDEX[:8] = [0x00, 0x3F, 0x40, 0x7F, 0x80, 0xBF, 0xC0, 0xFF]
INDEX2 = [(i * 53 + 200) & 0xFF for i in range(64)]
def model(t1, index, t2, mask, z):
    out = []
    for lane in range(64):
        if mask >> lane & 1:
            idx = index[lane]
            out.append(t2[idx & 0x3F] if idx & 0x40 else t1[idx & 0x3F])
        elif z: out.append(0)
        else: out.append(t1[lane])
    return pack_bytes(out)
ALL = (1 << 64) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,101,74,125,209], 2, ('x', 17), 50), ([98,178,101,202,125,209], 2, ('x', 17), 58), ([98,18,125,207,125,255], 15, ('x', 31), 15), ([98,178,5,73,125,192], 0, ('x', 16), 241), ([98,50,85,75,125,204], 9, ('x', 20), 83), ([98,18,13,205,125,197], 8, ('x', 29), 237), ([98,178,117,78,125,251], 7, ('x', 19), 22), ([98,178,45,76,125,221], 3, ('x', 21), 164), ([98,50,77,74,125,230], 12, ('x', 22), 98), ([98,178,109,73,125,201], 1, ('x', 17), 33), ([98,146,61,73,125,232], 5, ('x', 24), 129), ([98,50,69,79,125,208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2b", ("x", a), b, 64, cc, 6))
                base = [98,178,101,74,125,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,177),(1,179),(1,176),(1,182),(1,186),(2,229),(2,97),(2,100),(2,102),(2,103),(3,72),(3,10),(3,42),(3,90),(3,66),(4,124),(4,126),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1 << 63) | 1, 0xFF, 0xFF << 56, 0xFF00FF00FF00FF00]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_bytes(T1), 3: pack_bytes(INDEX), 17: pack_bytes(T2)})
                    m.step(dec(mod, [98,178,101,74,125,209]))
                    self.assertEqual(m.zmm[2], model(T1, INDEX, T2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(T1, INDEX, T2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_bytes(T1), 3: pack_bytes(INDEX), 17: pack_bytes(T2)})
                    m.step(dec(mod, [98,178,101,202,125,209]))
                    self.assertEqual(m.zmm[2], model(T1, INDEX, T2, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_bytes(T1), 0: pack_bytes(INDEX2), 31: pack_bytes(T2)})
                m.step(dec(mod, [98,18,125,207,125,255])); self.assertEqual(m.zmm[15], model(T1, INDEX2, T2, ALL, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={0: pack_bytes(T1), 15: pack_bytes(INDEX), 16: pack_bytes(T2)})
                m.step(dec(mod, [98,178,5,73,125,192])); self.assertEqual(m.zmm[0], model(T1, INDEX, T2, 0x5555555555555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={9: pack_bytes(T1), 5: pack_bytes(INDEX2), 20: pack_bytes(T2)})
                m.step(dec(mod, [98,50,85,75,125,204])); self.assertEqual(m.zmm[9], model(T1, INDEX2, T2, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_bytes(T1), 14: pack_bytes(INDEX), 29: pack_bytes(T2)})
                m.step(dec(mod, [98,18,13,205,125,197])); self.assertEqual(m.zmm[8], model(T1, INDEX, T2, ALL, 1))
                # dest aliases index source (zmm3): table1 and index are the same bytes, read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack_bytes(INDEX), 17: pack_bytes(T2)})
                m.step(dec(mod, [98,178,101,74,125,217])); self.assertEqual(m.zmm[3], model(INDEX, INDEX, T2, ALL, 0))
                m = machine(mod, k={2: 0xAAAAAAAAAAAAAAAA}, zmm={3: pack_bytes(INDEX), 17: pack_bytes(T2)})
                m.step(dec(mod, [98,178,101,74,125,217])); self.assertEqual(m.zmm[3], model(INDEX, INDEX, T2, 0xAAAAAAAAAAAAAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_bytes(T1), 3: pack_bytes(INDEX), 17: pack_bytes(T2)})
            m.step(dec(mod, [98,178,101,74,125,209]))
            lanes = [(m.zmm[2] >> (8 * i)) & 0xFF for i in range(64)]
            # index mod 128: 00->T1[0], 3F->T1[63], 40->T2[0] (bit6 selects table2), 7F->T2[63],
            # 80->T1[0] (bit7 ignored), BF->T1[63], C0->T2[0], FF->T2[63]
            self.assertEqual(lanes[:8], [T1[0], T1[63], T2[0], T2[63], T1[0], T1[63], T2[0], T2[63]])
            m = machine(mod, k={2: 0}, zmm={2: pack_bytes(T1), 3: pack_bytes(INDEX), 17: pack_bytes(T2)})
            m.step(dec(mod, [98,178,101,74,125,209])); self.assertEqual(m.zmm[2], pack_bytes(T1))
            m = machine(mod, k={2: 0}, zmm={2: pack_bytes(T1), 3: pack_bytes(INDEX), 17: pack_bytes(T2)})
            m.step(dec(mod, [98,178,101,202,125,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 63}, zmm={2: pack_bytes(T1), 3: pack_bytes(INDEX), 17: pack_bytes(T2)})
            m.step(dec(mod, [98,178,101,74,125,209]))
            idx = INDEX[63]
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, T2[idx & 0x3F] if idx & 0x40 else T1[idx & 0x3F])
            self.assertEqual(m.zmm[2] & ((1 << 504) - 1), pack_bytes(T1) & ((1 << 504) - 1))
if __name__ == "__main__": unittest.main()
