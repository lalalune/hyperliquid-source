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
IDX = [0, 1, 31, 0x20, 0x21, 0x3F, 5, 0x25, 0x40, 0x60, 16, 0x30, 2, 0x22, 30, 0x3E, 7, 0x27, 15, 0x2F, 3, 0x23, 20, 0x34, 10, 0x2A, 25, 0x39, 0xFF, 0x1F, 12, 0x2C]
A = [0xA000 + i for i in range(32)]
A2 = [0xC100 + 3 * i for i in range(32)]
B = [0xB000 + i for i in range(32)]
def model(idx, a, b, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            w = idx[lane]
            out.append((b if w & 0x20 else a)[w & 31])
        elif z: out.append(0)
        else: out.append(idx[lane])
    return pack_words(out)
ALL = (1 << 32) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,229,74,117,209], 2, ('x',17), 50), ([98,178,229,202,117,209], 2, ('x',17), 58), ([98,18,253,207,117,255], 15, ('x',31), 15), ([98,178,133,73,117,192], 0, ('x',16), 241), ([98,50,213,75,117,204], 9, ('x',20), 83), ([98,18,141,205,117,197], 8, ('x',29), 237), ([98,178,245,78,117,251], 7, ('x',19), 22), ([98,178,173,76,117,221], 3, ('x',21), 164), ([98,50,205,74,117,230], 12, ('x',22), 98), ([98,178,237,73,117,201], 1, ('x',17), 33), ([98,146,189,73,117,232], 5, ('x',24), 129), ([98,50,197,79,117,208], 10, ('x',16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermi2w", ("x", a), b, 32, cc, 6))
                base = [98,178,229,74,117,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,177),(1,179),(1,176),(1,182),(1,186),(2,101),(2,225),(2,228),(2,230),(2,231),(3,10),(3,42),(3,106),(3,90),(3,66),(3,72),(4,116),(4,99),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, (1 << 31) | 1, 0xFF, 0xFF << 24, 0xFF00FF00]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_words(IDX), 3: pack_words(A), 17: pack_words(B)})
                    m.step(dec(mod, [98,178,229,74,117,209]))
                    self.assertEqual(m.zmm[2], model(IDX, A, B, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(IDX, A, B, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_words(IDX), 3: pack_words(A), 17: pack_words(B)})
                    m.step(dec(mod, [98,178,229,202,117,209]))
                    self.assertEqual(m.zmm[2], model(IDX, A, B, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_words(IDX), 0: pack_words(A2), 31: pack_words(B)})
                m.step(dec(mod, [98,18,253,207,117,255])); self.assertEqual(m.zmm[15], model(IDX, A2, B, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack_words(IDX), 15: pack_words(A), 16: pack_words(B)})
                m.step(dec(mod, [98,178,133,73,117,192])); self.assertEqual(m.zmm[0], model(IDX, A, B, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack_words(IDX), 5: pack_words(A2), 20: pack_words(B)})
                m.step(dec(mod, [98,50,213,75,117,204])); self.assertEqual(m.zmm[9], model(IDX, A2, B, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_words(IDX), 14: pack_words(A), 29: pack_words(B)})
                m.step(dec(mod, [98,18,141,205,117,197])); self.assertEqual(m.zmm[8], model(IDX, A, B, ALL, 1))
                # dest aliases table1 (zmm3 holds indices and table1), read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack_words(IDX), 17: pack_words(B)})
                m.step(dec(mod, [98,178,229,74,117,217])); self.assertEqual(m.zmm[3], model(IDX, IDX, B, ALL, 0))
                m = machine(mod, k={2: 0xAAAAAAAA}, zmm={3: pack_words(IDX), 17: pack_words(B)})
                m.step(dec(mod, [98,178,229,74,117,217])); self.assertEqual(m.zmm[3], model(IDX, IDX, B, 0xAAAAAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_words(IDX), 3: pack_words(A), 17: pack_words(B)})
            m.step(dec(mod, [98,178,229,74,117,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            # bit5 selects table, low5 word; bits15-6 ignored (0x40 -> A[0], 0x60 -> B[0], 0xFF -> B[31], 0x1F -> A[31])
            self.assertEqual(lanes[:12], [0xA000, 0xA001, 0xA01F, 0xB000, 0xB001, 0xB01F, 0xA005, 0xB005, 0xA000, 0xB000, 0xA010, 0xB010])
            self.assertEqual(lanes[28], 0xB01F); self.assertEqual(lanes[29], 0xA01F)
            # ignored-bits anchor: bits15-6 never select the table; bit5 alone does
            idx2 = [0x40, 0x60, 0x80, 0xA0, 0xFFFF, 0xFFDF, 0x7F, 0x1F] + [0] * 24
            m = machine(mod, k={2: ALL}, zmm={2: pack_words(idx2), 3: pack_words(A), 17: pack_words(B)})
            m.step(dec(mod, [98,178,229,74,117,209]))
            lanes2 = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes2[:8], [0xA000, 0xB000, 0xA000, 0xB000, 0xB01F, 0xA01F, 0xB01F, 0xA01F])
            m = machine(mod, k={2: 0}, zmm={2: pack_words(IDX), 3: pack_words(A), 17: pack_words(B)})
            m.step(dec(mod, [98,178,229,74,117,209])); self.assertEqual(m.zmm[2], pack_words(IDX))
            m = machine(mod, k={2: 0}, zmm={2: pack_words(IDX), 3: pack_words(A), 17: pack_words(B)})
            m.step(dec(mod, [98,178,229,202,117,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 31}, zmm={2: pack_words(IDX), 3: pack_words(A), 17: pack_words(B)})
            m.step(dec(mod, [98,178,229,74,117,209]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, 0xB00C)
            self.assertEqual(m.zmm[2] & ((1 << 496) - 1), pack_words(IDX) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
