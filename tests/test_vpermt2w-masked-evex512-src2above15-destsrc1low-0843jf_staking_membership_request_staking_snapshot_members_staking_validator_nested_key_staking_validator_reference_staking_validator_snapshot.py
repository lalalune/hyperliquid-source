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
def pack_words(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
T1 = [1000 + i for i in range(32)]
T2 = [2000 + i for i in range(32)]
IDX = [0, 31, 32, 63, 0xFFFF, 0xFFC0, 0x80 | 5, 0x20 | 7, 1, 33, 62, 30, 0x40 | 9, 0x60 | 10, 15, 47, 16, 48, 2, 34, 3, 35, 4, 36, 5, 37, 6, 38, 7, 39, 8, 40]
IDX2 = [63 - i for i in range(32)]
def model(t1, idx, t2, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            sel = idx[lane] & 31
            out.append(t2[sel] if idx[lane] >> 5 & 1 else t1[sel])
        elif z: out.append(0)
        else: out.append(t1[lane])
    return pack_words(out)
ALL = (1 << 32) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,229,74,125,209], 2, ('x',17), 50), ([98,178,229,202,125,209], 2, ('x',17), 58), ([98,18,253,207,125,255], 15, ('x',31), 15), ([98,178,133,73,125,192], 0, ('x',16), 241), ([98,50,213,75,125,204], 9, ('x',20), 83), ([98,18,141,205,125,197], 8, ('x',29), 237), ([98,178,245,78,125,251], 7, ('x',19), 22), ([98,178,173,76,125,221], 3, ('x',21), 164), ([98,50,205,74,125,230], 12, ('x',22), 98), ([98,178,237,73,125,201], 1, ('x',17), 33), ([98,146,189,73,125,232], 5, ('x',24), 129), ([98,50,197,79,125,208], 10, ('x',16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2w", ("x", a), b, 32, cc, 6))
                base = [98,178,229,74,125,209]
                bad = []
                for idx, val in [(1,162),(1,177),(1,179),(1,176),(1,242),(2,101),(2,228),(2,230),(2,231),(2,225),(3,10),(3,42),(3,106),(3,90),(3,66),(3,72),(4,124),(4,126),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, (1 << 31) | 1, 0xFF, 0xFF << 24, 0xFF00FF00]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_words(T1), 3: pack_words(IDX), 17: pack_words(T2)})
                    m.step(dec(mod, [98,178,229,74,125,209]))
                    self.assertEqual(m.zmm[2], model(T1, IDX, T2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(T1, IDX, T2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_words(T1), 3: pack_words(IDX), 17: pack_words(T2)})
                    m.step(dec(mod, [98,178,229,202,125,209]))
                    self.assertEqual(m.zmm[2], model(T1, IDX, T2, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_words(T1), 0: pack_words(IDX2), 31: pack_words(T2)})
                m.step(dec(mod, [98,18,253,207,125,255])); self.assertEqual(m.zmm[15], model(T1, IDX2, T2, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack_words(T1), 15: pack_words(IDX), 16: pack_words(T2)})
                m.step(dec(mod, [98,178,133,73,125,192])); self.assertEqual(m.zmm[0], model(T1, IDX, T2, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack_words(T1), 5: pack_words(IDX2), 20: pack_words(T2)})
                m.step(dec(mod, [98,50,213,75,125,204])); self.assertEqual(m.zmm[9], model(T1, IDX2, T2, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_words(T1), 14: pack_words(IDX), 29: pack_words(T2)})
                m.step(dec(mod, [98,18,141,205,125,197])); self.assertEqual(m.zmm[8], model(T1, IDX, T2, ALL, 1))
                # dest aliases index source (zmm3): table1 is the index words, read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack_words(IDX), 17: pack_words(T2)})
                m.step(dec(mod, [98,178,229,74,125,217])); self.assertEqual(m.zmm[3], model(IDX, IDX, T2, ALL, 0))
                m = machine(mod, k={2: 0xAAAAAAAA}, zmm={3: pack_words(IDX), 17: pack_words(T2)})
                m.step(dec(mod, [98,178,229,74,125,217])); self.assertEqual(m.zmm[3], model(IDX, IDX, T2, 0xAAAAAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_words(T1), 3: pack_words(IDX), 17: pack_words(T2)})
            m.step(dec(mod, [98,178,229,74,125,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            # 0->T1[0], 31->T1[31], 32->T2[0], 63->T2[31], 0xFFFF->T2[31],
            # 0xFFC0->T1[0] (upper bits ignored), 0x85->T1[5] (bit7 ignored),
            # 0x27->T2[7] (bit5 selects table)
            self.assertEqual(lanes[:8], [1000, 1031, 2000, 2031, 2031, 1000, 1005, 2007])
            m = machine(mod, k={2: 0}, zmm={2: pack_words(T1), 3: pack_words(IDX), 17: pack_words(T2)})
            m.step(dec(mod, [98,178,229,74,125,209])); self.assertEqual(m.zmm[2], pack_words(T1))
            m = machine(mod, k={2: 0}, zmm={2: pack_words(T1), 3: pack_words(IDX), 17: pack_words(T2)})
            m.step(dec(mod, [98,178,229,202,125,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 31}, zmm={2: pack_words(T1), 3: pack_words(IDX), 17: pack_words(T2)})
            m.step(dec(mod, [98,178,229,74,125,209]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, 2008)
            self.assertEqual(m.zmm[2] & ((1 << 496) - 1), pack_words(T1) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
